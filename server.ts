import 'dotenv/config';
import { GoogleGenAI } from '@google/genai';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type Request, type Response } from 'express';
import multer from 'multer';
import {
  addUserAlertNote,
  checkDbHealth,
  deleteUserLogFile,
  ensureUserSettings,
  getOrCreateUser,
  getUserAlertDetail,
  getUserAlertsForExport,
  getUserDashboardActivity,
  getUserDashboardStats,
  getUserLogEvent,
  getUserRecentEvents,
  getUserReportsSummary,
  listUserAlerts,
  listUserLogFiles,
  listUserLogs,
  saveParsedLogUpload,
  updateUserAlertStatus,
  updateUserSettings,
  type DetectedAlertInput,
  type ParsedEventInput,
} from './src/db/queries.ts';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const BRIDGE_PATH = path.resolve(__dirname, 'backend', 'cli_bridge.py');
const SAMPLE_LOG_PATH = path.resolve(__dirname, 'sample_data', 'simulated_security.log');

interface BridgeResult {
  status: number;
  body: Record<string, any>;
}

class BridgeTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BridgeTimeoutError';
  }
}

function callPythonBridge(action: string, payload: Record<string, any> = {}): Promise<BridgeResult> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'python3',
      [BRIDGE_PATH],
      {
        cwd: __dirname,
        maxBuffer: 64 * 1024 * 1024,
        timeout: 55000,
      },
      (error, stdout, stderr) => {
        if (error) {
          const errAny = error as any;
          if (errAny.killed || errAny.signal === 'SIGTERM') {
            console.error(`Python bridge timed out during action "${action}".`);
            reject(new BridgeTimeoutError('Log processing timed out on the server.'));
            return;
          }
          console.error('Python bridge error:', stderr || error.message);
          reject(new Error('Internal log processing error.'));
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as BridgeResult;
          resolve(parsed);
        } catch {
          reject(new Error('Invalid response from log engine.'));
        }
      },
    );
    child.stdin?.on('error', (err) => {
      console.error('Python bridge stdin write error:', err.message);
    });
    child.stdin?.write(JSON.stringify({ action, payload, token: null }));
    child.stdin?.end();
  });
}

function isGeminiConfigured(): boolean {
  const key = (process.env.GEMINI_API_KEY || '').trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

function csvCell(val: unknown): string {
  let s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

function getAllowedCorsOrigins(): Set<string> {
  const origins = new Set<string>();
  const raw = (process.env.CORS_ORIGINS || '').trim();
  for (const item of raw.split(',')) {
    const trimmed = item.trim();
    if (trimmed && trimmed !== '*') origins.add(trimmed);
  }
  const appUrl = (process.env.APP_URL || '').trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      origins.add(new URL(appUrl).origin);
    } catch {
      // ignore invalid APP_URL placeholder
    }
  }
  return origins;
}

async function syncDbUser(req: AuthRequest) {
  const decoded = req.user!;
  const email = decoded.email || '';
  const name =
    (typeof decoded.name === 'string' && decoded.name.trim()) ||
    email.split('@')[0] ||
    'Security Analyst';
  return getOrCreateUser(decoded.uid, name, email);
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));

  const allowedOrigins = getAllowedCorsOrigins();
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    const rawHost = req.headers['x-forwarded-host'] || req.headers.host || '';
    const primaryHost = String(Array.isArray(rawHost) ? rawHost[0] : rawHost)
      .split(',')[0]
      .trim();
    let isSameHost = false;
    if (origin && primaryHost) {
      try {
        isSameHost = new URL(origin).host === primaryHost;
      } catch {
        isSameHost = false;
      }
    }
    if (origin && (isSameHost || allowedOrigins.has(origin))) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // Health endpoint (connects lazily on incoming request, never at startup)
  app.get('/api/health', async (_req: Request, res: Response) => {
    try {
      await checkDbHealth();
      res.status(200).json({ status: 'ok', database: 'connected', dialect: 'postgresql' });
    } catch {
      res.status(503).json({ status: 'error', database: 'unavailable', dialect: 'postgresql' });
    }
  });

  // Auth profile sync endpoint
  app.get('/api/auth/me', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      res.status(200).json(dbUser);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unable to verify session.';
      res.status(500).json({ detail: message });
    }
  });

  // Logs & Upload endpoints
  app.post('/api/logs/upload', requireAuth, (req: AuthRequest, res: Response) => {
    upload.single('file')(req, res, async (err: any) => {
      if (err) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ detail: 'File exceeds maximum size (5 MB upload limit).' });
          return;
        }
        res.status(400).json({ detail: 'Invalid multipart/form-data file upload request.' });
        return;
      }

      const file = req.file;
      if (!file) {
        res.status(400).json({ detail: 'No log file was provided.' });
        return;
      }

      const safeName = path.basename(file.originalname || 'upload.log');
      const ext = path.extname(safeName).toLowerCase();
      if (ext !== '.log' && ext !== '.txt') {
        res.status(400).json({ detail: 'Unsupported file format. Only .log and .txt files are allowed.' });
        return;
      }

      if (file.size === 0 || file.buffer.length === 0) {
        res.status(400).json({ detail: 'Uploaded log file is empty.' });
        return;
      }

      if (file.buffer.includes(0)) {
        res.status(400).json({
          detail: 'Binary content is not supported. Please upload a plain-text .log or .txt file.',
        });
        return;
      }

      try {
        const dbUser = await syncDbUser(req);
        const settings = await ensureUserSettings(dbUser.id);
        const content = file.buffer.toString('utf8');

        const parsed = await callPythonBridge('parse_and_detect', {
          filename: safeName,
          content,
          file_size: file.size,
          thresholds: settings.detection_thresholds,
        });

        if (parsed.status !== 200) {
          res.status(parsed.status).json(parsed.body);
          return;
        }

        const saved = await saveParsedLogUpload({
          userId: dbUser.id,
          filename: parsed.body.filename,
          fileSize: file.size,
          totalLines: parsed.body.total_lines,
          skippedLines: parsed.body.skipped_lines,
          isSimulated: false,
          parsedEvents: (parsed.body.parsed_events || []) as ParsedEventInput[],
          detectedAlerts: (parsed.body.detected_alerts || []) as DetectedAlertInput[],
        });

        res.status(201).json(saved);
      } catch (error) {
        if (error instanceof BridgeTimeoutError) {
          res.status(504).json({ detail: 'Log parsing and threat analysis timed out on the server.' });
          return;
        }
        const message = error instanceof Error ? error.message : 'Failed to process uploaded log file.';
        res.status(500).json({ detail: message });
      }
    });
  });

  app.post('/api/logs/load-sample', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      if (!fs.existsSync(SAMPLE_LOG_PATH)) {
        res.status(404).json({ detail: 'Sample dataset file is unavailable.' });
        return;
      }
      const dbUser = await syncDbUser(req);
      const settings = await ensureUserSettings(dbUser.id);
      const content = fs.readFileSync(SAMPLE_LOG_PATH, 'utf8');
      const fileSize = Buffer.byteLength(content, 'utf8');

      const parsed = await callPythonBridge('parse_and_detect', {
        filename: 'simulated_security.log',
        content,
        file_size: fileSize,
        thresholds: settings.detection_thresholds,
      });

      if (parsed.status !== 200) {
        res.status(parsed.status).json(parsed.body);
        return;
      }

      const saved = await saveParsedLogUpload({
        userId: dbUser.id,
        filename: 'simulated_security.log',
        fileSize,
        totalLines: parsed.body.total_lines,
        skippedLines: parsed.body.skipped_lines,
        isSimulated: true,
        parsedEvents: (parsed.body.parsed_events || []) as ParsedEventInput[],
        detectedAlerts: (parsed.body.detected_alerts || []) as DetectedAlertInput[],
      });

      res.status(201).json(saved);
    } catch (error) {
      if (error instanceof BridgeTimeoutError) {
        res.status(504).json({ detail: 'Sample dataset analysis timed out on the server.' });
        return;
      }
      res.status(500).json({ detail: 'Unable to load simulated dataset.' });
    }
  });

  app.get('/api/logs/sample-download', (_req: Request, res: Response) => {
    if (!fs.existsSync(SAMPLE_LOG_PATH)) {
      res.status(404).json({ detail: 'Sample file not found.' });
      return;
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="simulated_security.log"');
    res.sendFile(SAMPLE_LOG_PATH);
  });

  app.get('/api/logs/files', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const files = await listUserLogFiles(dbUser.id);
      res.status(200).json({ files });
    } catch {
      res.status(500).json({ detail: 'Failed to load uploaded files.' });
    }
  });

  app.delete('/api/logs/files/:id', requireAuth, async (req: AuthRequest, res: Response) => {
    const fileId = Number(req.params.id);
    if (!Number.isInteger(fileId) || fileId <= 0) {
      res.status(400).json({ detail: 'Invalid log file identifier.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const deleted = await deleteUserLogFile(dbUser.id, fileId);
      if (!deleted) {
        res.status(404).json({ detail: 'Log file not found.' });
        return;
      }
      res.status(200).json({ message: 'Log file deleted.' });
    } catch {
      res.status(500).json({ detail: 'Failed to delete log file.' });
    }
  });

  app.get('/api/logs', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const data = await listUserLogs(dbUser.id, req.query as Record<string, any>);
      res.status(200).json(data);
    } catch {
      res.status(500).json({ detail: 'Failed to query log events.' });
    }
  });

  app.get('/api/logs/:id', requireAuth, async (req: AuthRequest, res: Response) => {
    const eventId = Number(req.params.id);
    if (!Number.isInteger(eventId) || eventId <= 0) {
      res.status(400).json({ detail: 'Invalid log event identifier.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const ev = await getUserLogEvent(dbUser.id, eventId);
      if (!ev) {
        res.status(404).json({ detail: 'Log event not found.' });
        return;
      }
      res.status(200).json(ev);
    } catch {
      res.status(500).json({ detail: 'Failed to fetch log event.' });
    }
  });

  // Dashboard endpoints
  app.get('/api/dashboard/stats', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const stats = await getUserDashboardStats(dbUser.id, String(req.query.date_range || 'all'));
      res.status(200).json(stats);
    } catch {
      res.status(500).json({ detail: 'Failed to load dashboard stats.' });
    }
  });

  app.get('/api/dashboard/activity', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const series = await getUserDashboardActivity(dbUser.id, String(req.query.date_range || 'all'));
      res.status(200).json({ series });
    } catch {
      res.status(500).json({ detail: 'Failed to load activity series.' });
    }
  });

  app.get('/api/dashboard/recent-events', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const events = await getUserRecentEvents(dbUser.id);
      res.status(200).json({ events });
    } catch {
      res.status(500).json({ detail: 'Failed to load recent events.' });
    }
  });

  // Threat alerts & Incident endpoints
  app.get('/api/alerts', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const data = await listUserAlerts(dbUser.id, req.query as Record<string, any>);
      res.status(200).json(data);
    } catch {
      res.status(500).json({ detail: 'Failed to load alerts.' });
    }
  });

  app.get('/api/alerts/:id', requireAuth, async (req: AuthRequest, res: Response) => {
    const alertId = Number(req.params.id);
    if (!Number.isInteger(alertId) || alertId <= 0) {
      res.status(400).json({ detail: 'Invalid alert identifier.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const detail = await getUserAlertDetail(dbUser.id, alertId);
      if (!detail) {
        res.status(404).json({ detail: 'Security alert not found.' });
        return;
      }
      res.status(200).json(detail);
    } catch {
      res.status(500).json({ detail: 'Failed to load incident details.' });
    }
  });

  app.patch('/api/alerts/:id/status', requireAuth, async (req: AuthRequest, res: Response) => {
    const alertId = Number(req.params.id);
    const status = String(req.body?.status || '');
    if (!Number.isInteger(alertId) || alertId <= 0) {
      res.status(400).json({ detail: 'Invalid alert identifier.' });
      return;
    }
    if (!['Open', 'Investigating', 'Resolved'].includes(status)) {
      res.status(400).json({ detail: 'Status must be Open, Investigating, or Resolved.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const updated = await updateUserAlertStatus(dbUser.id, alertId, status);
      if (!updated) {
        res.status(404).json({ detail: 'Security alert not found.' });
        return;
      }
      res.status(200).json({ alert: updated });
    } catch {
      res.status(500).json({ detail: 'Failed to update alert status.' });
    }
  });

  app.post('/api/alerts/:id/notes', requireAuth, async (req: AuthRequest, res: Response) => {
    const alertId = Number(req.params.id);
    const noteText = String(req.body?.note || '').trim();
    if (!Number.isInteger(alertId) || alertId <= 0) {
      res.status(400).json({ detail: 'Invalid alert identifier.' });
      return;
    }
    if (!noteText) {
      res.status(400).json({ detail: 'Note cannot be empty.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const created = await addUserAlertNote(dbUser.id, alertId, noteText);
      if (!created) {
        res.status(404).json({ detail: 'Security alert not found.' });
        return;
      }
      res.status(201).json({ note: created });
    } catch {
      res.status(500).json({ detail: 'Failed to save investigation note.' });
    }
  });

  app.post('/api/alerts/:id/explain', requireAuth, async (req: AuthRequest, res: Response) => {
    const alertId = Number(req.params.id);
    if (!Number.isInteger(alertId) || alertId <= 0) {
      res.status(400).json({ detail: 'Invalid alert identifier.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const detail = await getUserAlertDetail(dbUser.id, alertId);
      if (!detail) {
        res.status(404).json({ detail: 'Security alert not found.' });
        return;
      }

      if (!isGeminiConfigured()) {
        res.status(503).json({
          detail: 'Gemini AI integration is unavailable because GEMINI_API_KEY is not configured.',
        });
        return;
      }

      const { alert, related_events: relatedEvents } = detail;
      const sanitizedPayload = {
        detection_rule: alert.detection_rule,
        severity: alert.severity,
        source_ip: alert.source_ip || 'not recorded',
        username: alert.username || 'not recorded',
        matching_event_count: alert.matching_event_count,
        first_seen: alert.first_seen,
        last_seen: alert.last_seen,
        rule_explanation: alert.description,
        observed_excerpts: relatedEvents.slice(0, 8).map((ev) => ({
          timestamp: ev.timestamp || 'unrecorded',
          event_type: ev.event_type,
          log_level: ev.log_level,
          message: ev.message,
        })),
      };

      const ai = new GoogleGenAI({
        apiKey: process.env.GEMINI_API_KEY,
      });

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        system_instruction:
          'You are a careful defensive cybersecurity analyst assisting a system administrator. ' +
          'Analyze ONLY the sanitized incident summary and log excerpts provided. ' +
          'Do not invent IP locations, unrecorded user roles, or missing facts. ' +
          'Clearly distinguish observed log evidence from possible explanations, and never claim an attack is confirmed unless conclusive proof is present.',
        input:
          'Provide a clear, beginner-friendly security analysis of this LogWatch alert:\n' +
          JSON.stringify(sanitizedPayload, null, 2),
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              what_happened: { type: 'string', description: 'Summary of observed events only.' },
              why_flagged: { type: 'string', description: 'Why the deterministic rule triggered.' },
              possible_risk: { type: 'string', description: 'Potential risks without overclaiming.' },
              investigation_steps: {
                type: 'string',
                description: 'Concrete verification steps for an admin.',
              },
              preventive_steps: { type: 'string', description: 'Defensive hardening recommendations.' },
            },
            required: [
              'what_happened',
              'why_flagged',
              'possible_risk',
              'investigation_steps',
              'preventive_steps',
            ],
          },
        },
      });

      const rawText = interaction.output_text?.trim();
      if (!rawText) {
        res.status(502).json({ detail: 'AI model returned an empty response.' });
        return;
      }
      const explanation = JSON.parse(rawText);
      res.status(200).json({ explanation });
    } catch (err: any) {
      const msg = String(err?.message || '');
      if (msg.includes('API_KEY_INVALID') || msg.includes('PERMISSION_DENIED')) {
        res.status(503).json({
          detail: 'Gemini API key was rejected. Check Settings > Secrets to configure a valid key.',
        });
        return;
      }
      res.status(502).json({
        detail: 'Unable to reach Gemini AI service right now. Deterministic rule details remain available.',
      });
    }
  });

  // Reports endpoints
  app.get('/api/reports/summary', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const summary = await getUserReportsSummary(dbUser.id);
      res.status(200).json(summary);
    } catch {
      res.status(500).json({ detail: 'Failed to generate security report.' });
    }
  });

  app.get('/api/reports/export', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const alerts = await getUserAlertsForExport(dbUser.id);
      const header = [
        'ID',
        'Detection Rule',
        'Severity',
        'Status',
        'Source IP',
        'Username',
        'Matches',
        'First Seen',
        'Last Seen',
        'Simulated',
        'Description',
      ]
        .map(csvCell)
        .join(',');
      const lines = alerts.map((a) =>
        [
          a.id,
          a.detection_rule,
          a.severity,
          a.status,
          a.source_ip || '',
          a.username || '',
          a.matching_event_count,
          a.first_seen,
          a.last_seen,
          a.is_simulated ? 'Yes' : 'No',
          a.description,
        ]
          .map(csvCell)
          .join(','),
      );
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="logwatch_security_report.csv"');
      res.status(200).send([header, ...lines].join('\r\n'));
    } catch {
      res.status(500).json({ detail: 'Failed to export CSV report.' });
    }
  });

  // Settings endpoints
  app.get('/api/settings', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const dbUser = await syncDbUser(req);
      const settings = await ensureUserSettings(dbUser.id);
      res.status(200).json({
        user: {
          id: dbUser.id,
          name: dbUser.name,
          email: dbUser.email,
          created_at: dbUser.created_at,
        },
        detection_thresholds: settings.detection_thresholds,
        notification_preferences: settings.notification_preferences,
        ai_configured: isGeminiConfigured(),
      });
    } catch {
      res.status(500).json({ detail: 'Failed to load settings.' });
    }
  });

  app.put('/api/settings', requireAuth, async (req: AuthRequest, res: Response) => {
    const newName = typeof req.body?.name === 'string' ? req.body.name.trim() : undefined;
    if (newName !== undefined && newName.length < 2) {
      res.status(400).json({ detail: 'Name must be at least 2 characters.' });
      return;
    }
    try {
      const dbUser = await syncDbUser(req);
      const updated = await updateUserSettings(dbUser.id, {
        name: newName,
        detection_thresholds: req.body?.detection_thresholds,
        notification_preferences: req.body?.notification_preferences,
      });
      res.status(200).json({ ...updated, ai_configured: isGeminiConfigured() });
    } catch {
      res.status(500).json({ detail: 'Failed to save settings.' });
    }
  });

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ detail: 'API endpoint not found.' });
  });

  // Vite dev middleware or static production build
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(3000, '0.0.0.0', () => {
    console.log('LogWatch server listening on http://0.0.0.0:3000');
  });
}

startServer();
