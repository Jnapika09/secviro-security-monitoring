import { and, asc, count, desc, eq, gte, ilike, inArray, lte, ne, or, sql } from 'drizzle-orm';
import { db } from './index.ts';
import {
  incidentNotes,
  logEvents,
  logFiles,
  securityAlerts,
  userSettings,
  users,
} from './schema.ts';

export const DEFAULT_THRESHOLDS = {
  failed_login_threshold: 5,
  failed_login_window_minutes: 5,
  brute_force_threshold: 8,
  brute_force_window_minutes: 10,
  suspicious_login_window_minutes: 15,
  error_spike_threshold: 10,
  error_spike_window_minutes: 5,
  multi_account_threshold: 3,
  multi_account_window_minutes: 10,
  privilege_alert_enabled: true,
};

export const DEFAULT_NOTIFICATION_PREFS = {
  email_critical_alerts: true,
  digest_summary: false,
};

function mergeThresholds(raw?: Record<string, any> | null) {
  return { ...DEFAULT_THRESHOLDS, ...(raw || {}) };
}

function dbError(label: string, error: unknown): Error {
  console.error(`${label}:`, error);
  return new Error('Database query failed. Please try again later.', { cause: error });
}

function dateCutoff(dateRange: string): Date | null {
  const now = Date.now();
  if (dateRange === '24h') return new Date(now - 24 * 60 * 60 * 1000);
  if (dateRange === '7d') return new Date(now - 7 * 24 * 60 * 60 * 1000);
  if (dateRange === '30d') return new Date(now - 30 * 24 * 60 * 60 * 1000);
  return null;
}

function formatEventRow(row: typeof logEvents.$inferSelect) {
  return {
    id: row.id,
    log_file_id: row.logFileId,
    timestamp: row.timestamp,
    source_ip: row.sourceIp,
    username: row.username,
    event_type: row.eventType,
    log_level: row.logLevel,
    severity: row.severity,
    message: row.message,
    raw_log: row.rawLog,
    is_simulated: row.isSimulated,
    created_at: row.createdAt.toISOString(),
  };
}

function formatAlertRow(row: typeof securityAlerts.$inferSelect) {
  return {
    id: row.id,
    detection_rule: row.detectionRule,
    source_ip: row.sourceIp,
    username: row.username,
    severity: row.severity,
    description: row.description,
    recommendations: row.recommendations || [],
    related_event_ids: row.relatedEventIds || [],
    matching_event_count: row.matchingEventCount,
    first_seen: row.firstSeen,
    last_seen: row.lastSeen,
    status: row.status as 'Open' | 'Investigating' | 'Resolved',
    is_simulated: row.isSimulated,
    created_at: row.createdAt.toISOString(),
  };
}

export async function checkDbHealth() {
  try {
    await db.execute(sql`SELECT 1`);
    return true;
  } catch (error) {
    throw dbError('Database health check failed', error);
  }
}

export async function getOrCreateUser(uid: string, name: string, email: string) {
  try {
    const safeName = (name || email.split('@')[0] || 'Security Analyst').trim();
    const safeEmail = (email || '').trim().toLowerCase();
    const result = await db
      .insert(users)
      .values({ uid, name: safeName, email: safeEmail })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email: safeEmail },
      })
      .returning();
    const user = result[0];
    await ensureUserSettings(user.id);
    return {
      id: user.id,
      uid: user.uid,
      name: user.name,
      email: user.email,
      created_at: user.createdAt.toISOString(),
    };
  } catch (error) {
    throw dbError('Database user upsert failed', error);
  }
}

export async function ensureUserSettings(userId: number) {
  try {
    const existing = await db
      .select()
      .from(userSettings)
      .where(eq(userSettings.userId, userId))
      .limit(1);

    if (existing.length > 0) {
      return {
        detection_thresholds: mergeThresholds(existing[0].detectionThresholds),
        notification_preferences: {
          ...DEFAULT_NOTIFICATION_PREFS,
          ...(existing[0].notificationPreferences || {}),
        },
        updated_at: existing[0].updatedAt.toISOString(),
      };
    }

    const inserted = await db
      .insert(userSettings)
      .values({
        userId,
        detectionThresholds: DEFAULT_THRESHOLDS,
        notificationPreferences: DEFAULT_NOTIFICATION_PREFS,
      })
      .onConflictDoNothing({ target: userSettings.userId })
      .returning();

    if (inserted.length > 0) {
      return {
        detection_thresholds: DEFAULT_THRESHOLDS,
        notification_preferences: DEFAULT_NOTIFICATION_PREFS,
        updated_at: inserted[0].updatedAt.toISOString(),
      };
    }

    const fallback = await db
      .select()
      .from(userSettings)
      .where(eq(userSettings.userId, userId))
      .limit(1);
    return {
      detection_thresholds: mergeThresholds(fallback[0]?.detectionThresholds),
      notification_preferences: {
        ...DEFAULT_NOTIFICATION_PREFS,
        ...(fallback[0]?.notificationPreferences || {}),
      },
      updated_at: (fallback[0]?.updatedAt || new Date()).toISOString(),
    };
  } catch (error) {
    throw dbError('Database settings lookup failed', error);
  }
}

export async function updateUserSettings(
  userId: number,
  payload: {
    name?: string;
    detection_thresholds?: Record<string, any>;
    notification_preferences?: Record<string, any>;
  },
) {
  try {
    const current = await ensureUserSettings(userId);
    const thresholds = mergeThresholds(
      payload.detection_thresholds || current.detection_thresholds,
    );
    const prefs = payload.notification_preferences || current.notification_preferences;

    if (payload.name && payload.name.trim().length >= 2) {
      await db
        .update(users)
        .set({ name: payload.name.trim() })
        .where(eq(users.id, userId));
    }

    await db
      .update(userSettings)
      .set({
        detectionThresholds: thresholds,
        notificationPreferences: prefs,
        updatedAt: new Date(),
      })
      .where(eq(userSettings.userId, userId));

    const userRow = await db.select().from(users).where(eq(users.id, userId)).limit(1);
    return {
      user: {
        id: userRow[0].id,
        name: userRow[0].name,
        email: userRow[0].email,
        created_at: userRow[0].createdAt.toISOString(),
      },
      detection_thresholds: thresholds,
      notification_preferences: prefs,
    };
  } catch (error) {
    throw dbError('Database settings update failed', error);
  }
}

export interface ParsedEventInput {
  timestamp: string | null;
  source_ip: string | null;
  username: string | null;
  event_type: string;
  log_level: string;
  severity: string;
  message: string;
  raw_log: string;
}

export interface DetectedAlertInput {
  detection_rule: string;
  source_ip: string | null;
  username: string | null;
  severity: string;
  description: string;
  recommendations: string[];
  matching_event_count: number;
  first_seen: string;
  last_seen: string;
  related_event_ids: number[];
}

export async function saveParsedLogUpload(params: {
  userId: number;
  filename: string;
  fileSize: number;
  totalLines: number;
  skippedLines: number;
  isSimulated: boolean;
  parsedEvents: ParsedEventInput[];
  detectedAlerts: DetectedAlertInput[];
}) {
  const {
    userId,
    filename,
    fileSize,
    totalLines,
    skippedLines,
    isSimulated,
    parsedEvents,
    detectedAlerts,
  } = params;

  try {
    return await db.transaction(async (tx) => {
      const [fileRow] = await tx
        .insert(logFiles)
        .values({
          userId,
          filename,
          fileSize,
          totalLines,
          processedLines: parsedEvents.length,
          skippedLines,
          status: 'processed',
          isSimulated,
        })
        .returning();

      const insertedIds: number[] = [];
      const batchSize = 1000;
      for (let i = 0; i < parsedEvents.length; i += batchSize) {
        const chunk = parsedEvents.slice(i, i + batchSize).map((ev) => ({
          userId,
          logFileId: fileRow.id,
          timestamp: ev.timestamp,
          sourceIp: ev.source_ip,
          username: ev.username,
          eventType: ev.event_type,
          logLevel: ev.log_level,
          severity: ev.severity,
          message: ev.message,
          rawLog: ev.raw_log,
          isSimulated,
        }));
        const rows = await tx
          .insert(logEvents)
          .values(chunk)
          .returning({ id: logEvents.id });
        for (const r of rows) {
          insertedIds.push(r.id);
        }
      }

      const existingRows = await tx
        .select({
          detectionRule: securityAlerts.detectionRule,
          sourceIp: securityAlerts.sourceIp,
          username: securityAlerts.username,
          firstSeen: securityAlerts.firstSeen,
          lastSeen: securityAlerts.lastSeen,
        })
        .from(securityAlerts)
        .where(eq(securityAlerts.userId, userId));

      const existingKeys = new Set(
        existingRows.map(
          (r) =>
            `${r.detectionRule}|${r.sourceIp || ''}|${r.username || ''}|${r.firstSeen}|${r.lastSeen}`,
        ),
      );

      let alertsGenerated = 0;
      const alertRowsToInsert: Array<typeof securityAlerts.$inferInsert> = [];

      for (const alert of detectedAlerts) {
        const key = `${alert.detection_rule}|${alert.source_ip || ''}|${alert.username || ''}|${alert.first_seen}|${alert.last_seen}`;
        if (existingKeys.has(key)) continue;
        existingKeys.add(key);

        const mappedIds = (alert.related_event_ids || [])
          .map((idx) => insertedIds[idx])
          .filter((id): id is number => typeof id === 'number');

        alertRowsToInsert.push({
          userId,
          detectionRule: alert.detection_rule,
          sourceIp: alert.source_ip,
          username: alert.username,
          severity: alert.severity,
          description: alert.description,
          recommendations: alert.recommendations || [],
          relatedEventIds: mappedIds,
          matchingEventCount: alert.matching_event_count,
          firstSeen: alert.first_seen,
          lastSeen: alert.last_seen,
          status: 'Open',
          isSimulated,
        });
        alertsGenerated += 1;
      }

      for (let i = 0; i < alertRowsToInsert.length; i += 500) {
        await tx.insert(securityAlerts).values(alertRowsToInsert.slice(i, i + 500));
      }

      return {
        file_id: fileRow.id,
        filename,
        total_lines: totalLines,
        processed_lines: parsedEvents.length,
        skipped_lines: skippedLines,
        alerts_generated: alertsGenerated,
        is_simulated: isSimulated,
      };
    });
  } catch (error) {
    throw dbError('Database storage failed while saving log file', error);
  }
}

export async function listUserLogFiles(userId: number) {
  try {
    const rows = await db
      .select()
      .from(logFiles)
      .where(eq(logFiles.userId, userId))
      .orderBy(desc(logFiles.uploadedAt), desc(logFiles.id));
    return rows.map((r) => ({
      id: r.id,
      filename: r.filename,
      file_size: r.fileSize,
      total_lines: r.totalLines,
      processed_lines: r.processedLines,
      skipped_lines: r.skippedLines,
      status: r.status,
      is_simulated: r.isSimulated,
      uploaded_at: r.uploadedAt.toISOString(),
    }));
  } catch (error) {
    throw dbError('Database log file list query failed', error);
  }
}

export async function deleteUserLogFile(userId: number, fileId: number) {
  try {
    return await db.transaction(async (tx) => {
      const target = await tx
        .select({ id: logFiles.id })
        .from(logFiles)
        .where(and(eq(logFiles.id, fileId), eq(logFiles.userId, userId)))
        .limit(1);
      if (target.length === 0) return false;

      const evRows = await tx
        .select({ id: logEvents.id })
        .from(logEvents)
        .where(and(eq(logEvents.logFileId, fileId), eq(logEvents.userId, userId)));
      const eventIdSet = new Set(evRows.map((e) => e.id));

      if (eventIdSet.size > 0) {
        const userAlerts = await tx
          .select({ id: securityAlerts.id, relatedEventIds: securityAlerts.relatedEventIds })
          .from(securityAlerts)
          .where(eq(securityAlerts.userId, userId));
        const alertIdsToDelete = userAlerts
          .filter(
            (al) =>
              al.relatedEventIds.length > 0 &&
              al.relatedEventIds.every((eid) => eventIdSet.has(eid)),
          )
          .map((al) => al.id);
        if (alertIdsToDelete.length > 0) {
          await tx
            .delete(securityAlerts)
            .where(and(eq(securityAlerts.userId, userId), inArray(securityAlerts.id, alertIdsToDelete)));
        }
      }

      await tx
        .delete(logFiles)
        .where(and(eq(logFiles.id, fileId), eq(logFiles.userId, userId)));
      return true;
    });
  } catch (error) {
    throw dbError('Database log file deletion failed', error);
  }
}

export async function listUserLogs(userId: number, query: Record<string, any>) {
  try {
    const conditions = [eq(logEvents.userId, userId)];
    if (query.search) {
      const term = `%${String(query.search).trim()}%`;
      conditions.push(or(ilike(logEvents.message, term), ilike(logEvents.rawLog, term))!);
    }
    if (query.event_type) {
      conditions.push(eq(logEvents.eventType, String(query.event_type)));
    }
    if (query.severity) {
      conditions.push(eq(logEvents.severity, String(query.severity)));
    }
    if (query.source_ip) {
      conditions.push(ilike(logEvents.sourceIp, `%${String(query.source_ip).trim()}%`));
    }
    if (query.username) {
      conditions.push(ilike(logEvents.username, `%${String(query.username).trim()}%`));
    }
    if (query.date_from) {
      conditions.push(
        sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) >= ${String(query.date_from)}`,
      );
    }
    if (query.date_to) {
      conditions.push(
        sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) <= ${String(query.date_to)}`,
      );
    }

    const whereClause = and(...conditions);
    const sortAsc = String(query.sort_order || 'desc').toLowerCase() === 'asc';
    const page = Math.max(1, Number(query.page || 1));
    const pageSize = Math.min(100, Math.max(1, Number(query.page_size || 25)));
    const offset = (page - 1) * pageSize;

    const [{ total }] = await db
      .select({ total: count() })
      .from(logEvents)
      .where(whereClause);

    const sortExpr = sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))`;
    const rows = await db
      .select()
      .from(logEvents)
      .where(whereClause)
      .orderBy(sortAsc ? asc(sortExpr) : desc(sortExpr), sortAsc ? asc(logEvents.id) : desc(logEvents.id))
      .limit(pageSize)
      .offset(offset);

    return {
      items: rows.map(formatEventRow),
      total: Number(total),
      page,
      page_size: pageSize,
    };
  } catch (error) {
    throw dbError('Database log explorer query failed', error);
  }
}

export async function getUserLogEvent(userId: number, eventId: number) {
  try {
    const rows = await db
      .select()
      .from(logEvents)
      .where(and(eq(logEvents.id, eventId), eq(logEvents.userId, userId)))
      .limit(1);
    return rows[0] ? formatEventRow(rows[0]) : null;
  } catch (error) {
    throw dbError('Database log event lookup failed', error);
  }
}

export async function getUserDashboardStats(userId: number, dateRange: string) {
  try {
    const cutoff = dateCutoff(dateRange);
    const cutoffIso = cutoff ? cutoff.toISOString().replace(/\.\d{3}Z$/, 'Z') : null;

    const evConditions = [eq(logEvents.userId, userId)];
    if (cutoffIso) {
      evConditions.push(
        sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) >= ${cutoffIso}`,
      );
    }
    const alConditions = [eq(securityAlerts.userId, userId)];
    if (cutoffIso) {
      alConditions.push(gte(securityAlerts.lastSeen, cutoffIso));
    }

    const [{ totalEvents }] = await db
      .select({ totalEvents: count() })
      .from(logEvents)
      .where(and(...evConditions));

    const [{ suspiciousEvents }] = await db
      .select({ suspiciousEvents: count() })
      .from(logEvents)
      .where(and(...evConditions, inArray(logEvents.severity, ['Critical', 'High', 'Medium'])));

    const [{ criticalAlerts }] = await db
      .select({ criticalAlerts: count() })
      .from(securityAlerts)
      .where(
        and(
          ...alConditions,
          eq(securityAlerts.severity, 'Critical'),
          ne(securityAlerts.status, 'Resolved'),
        ),
      );

    const [{ monitoredSources }] = await db
      .select({ monitoredSources: count() })
      .from(logFiles)
      .where(eq(logFiles.userId, userId));

    const lastFileRows = await db
      .select({ uploadedAt: logFiles.uploadedAt })
      .from(logFiles)
      .where(eq(logFiles.userId, userId))
      .orderBy(desc(logFiles.uploadedAt), desc(logFiles.id))
      .limit(1);

    const sevRows = await db
      .select({ severity: securityAlerts.severity, c: count() })
      .from(securityAlerts)
      .where(and(...alConditions))
      .groupBy(securityAlerts.severity);

    const severityDistribution: Record<string, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
    };
    for (const r of sevRows) {
      severityDistribution[r.severity] = Number(r.c);
    }

    const sourcesNum = Number(monitoredSources);
    return {
      total_events: Number(totalEvents),
      suspicious_events: Number(suspiciousEvents),
      critical_alerts: Number(criticalAlerts),
      monitored_sources: sourcesNum,
      severity_distribution: severityDistribution,
      last_analysis_at: lastFileRows[0]?.uploadedAt.toISOString() || null,
      ingestion_status: sourcesNum > 0 ? 'Operational' : 'Awaiting Logs',
    };
  } catch (error) {
    throw dbError('Database dashboard stats query failed', error);
  }
}

export async function getUserDashboardActivity(userId: number, dateRange: string) {
  try {
    const cutoff = dateCutoff(dateRange);
    const cutoffIso = cutoff ? cutoff.toISOString().replace(/\.\d{3}Z$/, 'Z') : null;
    const conditions = [eq(logEvents.userId, userId)];
    if (cutoffIso) {
      conditions.push(
        sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) >= ${cutoffIso}`,
      );
    }

    const rows = await db
      .select({
        timestamp: logEvents.timestamp,
        createdAt: logEvents.createdAt,
        severity: logEvents.severity,
      })
      .from(logEvents)
      .where(and(...conditions));

    const buckets = new Map<string, { time: string; total: number; suspicious: number }>();
    for (const r of rows) {
      const tsStr = r.timestamp || r.createdAt.toISOString();
      const key = `${tsStr.slice(0, 13).replace('T', ' ')}:00`;
      const existing = buckets.get(key) || { time: key, total: 0, suspicious: 0 };
      existing.total += 1;
      if (r.severity === 'Critical' || r.severity === 'High' || r.severity === 'Medium') {
        existing.suspicious += 1;
      }
      buckets.set(key, existing);
    }

    return Array.from(buckets.values()).sort((a, b) => a.time.localeCompare(b.time));
  } catch (error) {
    throw dbError('Database activity series query failed', error);
  }
}

export async function getUserRecentEvents(userId: number) {
  try {
    const sortExpr = sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))`;
    const rows = await db
      .select()
      .from(logEvents)
      .where(eq(logEvents.userId, userId))
      .orderBy(desc(sortExpr), desc(logEvents.id))
      .limit(8);
    return rows.map(formatEventRow);
  } catch (error) {
    throw dbError('Database recent events query failed', error);
  }
}

export async function listUserAlerts(userId: number, query: Record<string, any>) {
  try {
    const conditions = [eq(securityAlerts.userId, userId)];
    if (query.severity) conditions.push(eq(securityAlerts.severity, String(query.severity)));
    if (query.status) conditions.push(eq(securityAlerts.status, String(query.status)));
    if (query.detection_rule) {
      conditions.push(eq(securityAlerts.detectionRule, String(query.detection_rule)));
    }
    if (query.source_ip) {
      conditions.push(ilike(securityAlerts.sourceIp, `%${String(query.source_ip).trim()}%`));
    }
    if (query.date_range) {
      const cutoff = dateCutoff(String(query.date_range));
      if (cutoff) {
        conditions.push(gte(securityAlerts.lastSeen, cutoff.toISOString().replace(/\.\d{3}Z$/, 'Z')));
      }
    }
    if (query.search) {
      const term = `%${String(query.search).trim()}%`;
      conditions.push(
        or(
          ilike(securityAlerts.description, term),
          ilike(securityAlerts.detectionRule, term),
          ilike(sql`COALESCE(${securityAlerts.username}, '')`, term),
        )!,
      );
    }

    const rows = await db
      .select()
      .from(securityAlerts)
      .where(and(...conditions))
      .orderBy(desc(securityAlerts.lastSeen), desc(securityAlerts.id));

    const [{ total }] = await db
      .select({ total: count() })
      .from(securityAlerts)
      .where(eq(securityAlerts.userId, userId));
    const [{ critical }] = await db
      .select({ critical: count() })
      .from(securityAlerts)
      .where(and(eq(securityAlerts.userId, userId), eq(securityAlerts.severity, 'Critical')));
    const [{ high }] = await db
      .select({ high: count() })
      .from(securityAlerts)
      .where(and(eq(securityAlerts.userId, userId), eq(securityAlerts.severity, 'High')));
    const [{ resolved }] = await db
      .select({ resolved: count() })
      .from(securityAlerts)
      .where(and(eq(securityAlerts.userId, userId), eq(securityAlerts.status, 'Resolved')));

    return {
      alerts: rows.map(formatAlertRow),
      summary: {
        total: Number(total),
        critical: Number(critical),
        high: Number(high),
        resolved: Number(resolved),
      },
    };
  } catch (error) {
    throw dbError('Database alerts query failed', error);
  }
}

export async function getUserAlertDetail(userId: number, alertId: number) {
  try {
    const rows = await db
      .select()
      .from(securityAlerts)
      .where(and(eq(securityAlerts.id, alertId), eq(securityAlerts.userId, userId)))
      .limit(1);
    if (rows.length === 0) return null;

    const alert = formatAlertRow(rows[0]);
    const relIds = (alert.related_event_ids || []).filter((id) => Number.isInteger(id));
    let relatedEvents: ReturnType<typeof formatEventRow>[] = [];
    if (relIds.length > 0) {
      const sortExpr = sql`COALESCE(${logEvents.timestamp}, to_char(${logEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))`;
      const evRows = await db
        .select()
        .from(logEvents)
        .where(and(eq(logEvents.userId, userId), inArray(logEvents.id, relIds)))
        .orderBy(asc(sortExpr), asc(logEvents.id));
      relatedEvents = evRows.map(formatEventRow);
    }

    const noteRows = await db
      .select()
      .from(incidentNotes)
      .where(and(eq(incidentNotes.alertId, alertId), eq(incidentNotes.userId, userId)))
      .orderBy(desc(incidentNotes.createdAt), desc(incidentNotes.id));

    return {
      alert,
      related_events: relatedEvents,
      notes: noteRows.map((n) => ({
        id: n.id,
        alert_id: n.alertId,
        note: n.note,
        created_at: n.createdAt.toISOString(),
      })),
    };
  } catch (error) {
    throw dbError('Database alert detail lookup failed', error);
  }
}

export async function updateUserAlertStatus(userId: number, alertId: number, status: string) {
  try {
    const updated = await db
      .update(securityAlerts)
      .set({ status })
      .where(and(eq(securityAlerts.id, alertId), eq(securityAlerts.userId, userId)))
      .returning();
    return updated[0] ? formatAlertRow(updated[0]) : null;
  } catch (error) {
    throw dbError('Database alert status update failed', error);
  }
}

export async function addUserAlertNote(userId: number, alertId: number, noteText: string) {
  try {
    const existing = await db
      .select({ id: securityAlerts.id })
      .from(securityAlerts)
      .where(and(eq(securityAlerts.id, alertId), eq(securityAlerts.userId, userId)))
      .limit(1);
    if (existing.length === 0) return null;

    const [inserted] = await db
      .insert(incidentNotes)
      .values({ alertId, userId, note: noteText })
      .returning();
    return {
      id: inserted.id,
      alert_id: inserted.alertId,
      note: inserted.note,
      created_at: inserted.createdAt.toISOString(),
    };
  } catch (error) {
    throw dbError('Database note creation failed', error);
  }
}

export async function getUserReportsSummary(userId: number) {
  try {
    const [{ totalEvents }] = await db
      .select({ totalEvents: count() })
      .from(logEvents)
      .where(eq(logEvents.userId, userId));

    const [{ suspiciousEvents }] = await db
      .select({ suspiciousEvents: count() })
      .from(logEvents)
      .where(
        and(
          eq(logEvents.userId, userId),
          inArray(logEvents.severity, ['Critical', 'High', 'Medium']),
        ),
      );

    const alerts = await db
      .select()
      .from(securityAlerts)
      .where(eq(securityAlerts.userId, userId));

    const sevCounts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const ruleCounts: Record<string, number> = {};
    const statusCounts = { Open: 0, Investigating: 0, Resolved: 0 };

    for (const a of alerts) {
      sevCounts[a.severity] = (sevCounts[a.severity] || 0) + 1;
      ruleCounts[a.detectionRule] = (ruleCounts[a.detectionRule] || 0) + 1;
      if (a.status === 'Open' || a.status === 'Investigating' || a.status === 'Resolved') {
        statusCounts[a.status] += 1;
      }
    }

    const topIpRows = await db
      .select({ ip: logEvents.sourceIp, cnt: count() })
      .from(logEvents)
      .where(
        and(
          eq(logEvents.userId, userId),
          sql`${logEvents.sourceIp} IS NOT NULL`,
          inArray(logEvents.severity, ['Critical', 'High', 'Medium']),
        ),
      )
      .groupBy(logEvents.sourceIp)
      .orderBy(desc(count()))
      .limit(8);

    const activitySeries = await getUserDashboardActivity(userId, 'all');

    return {
      total_events: Number(totalEvents),
      suspicious_events: Number(suspiciousEvents),
      severity_distribution: Object.entries(sevCounts).map(([name, c]) => ({ name, count: c })),
      top_rules: Object.entries(ruleCounts)
        .map(([rule, c]) => ({ rule, count: c }))
        .sort((a, b) => b.count - a.count),
      top_ips: topIpRows.map((r) => ({ ip: r.ip || '', count: Number(r.cnt) })),
      resolution_stats: statusCounts,
      activity_series: activitySeries,
    };
  } catch (error) {
    throw dbError('Database report summary failed', error);
  }
}

export async function getUserAlertsForExport(userId: number) {
  try {
    const rows = await db
      .select()
      .from(securityAlerts)
      .where(eq(securityAlerts.userId, userId))
      .orderBy(desc(securityAlerts.lastSeen));
    return rows.map(formatAlertRow);
  } catch (error) {
    throw dbError('Database alert export failed', error);
  }
}
