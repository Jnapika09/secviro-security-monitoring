import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { eq } from 'drizzle-orm';
import { db } from '../src/db/index.ts';
import {
  incidentNotes,
  logEvents,
  logFiles,
  securityAlerts,
  userSettings,
  users,
} from '../src/db/schema.ts';

/**
 * Non-destructive migration helper: copies existing records from data/logwatch.db (SQLite)
 * into Cloud SQL PostgreSQL without altering or deleting the source SQLite database.
 */
async function migrate() {
  const sqlitePath = path.resolve(process.cwd(), 'data', 'logwatch.db');
  if (!fs.existsSync(sqlitePath)) {
    console.log('No local SQLite file found at data/logwatch.db; nothing to migrate.');
    return;
  }

  const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
  const sqliteUsers = sqlite
    .prepare('SELECT id, name, email, created_at FROM users')
    .all() as Array<{ id: number; name: string; email: string; created_at: string }>;

  if (sqliteUsers.length === 0) {
    console.log('data/logwatch.db contains 0 user records; no rows required migration.');
    sqlite.close();
    return;
  }

  const userIdMap = new Map<number, number>();
  for (const su of sqliteUsers) {
    const legacyUid = `legacy-sqlite:${su.email.toLowerCase()}`;
    const existing = await db
      .select()
      .from(users)
      .where(eq(users.uid, legacyUid))
      .limit(1);
    if (existing.length > 0) {
      userIdMap.set(su.id, existing[0].id);
      continue;
    }
    const [inserted] = await db
      .insert(users)
      .values({
        uid: legacyUid,
        name: su.name,
        email: su.email.toLowerCase(),
        createdAt: new Date(su.created_at),
      })
      .returning();
    userIdMap.set(su.id, inserted.id);
  }

  const settingsRows = sqlite
    .prepare('SELECT user_id, detection_thresholds, notification_preferences, updated_at FROM user_settings')
    .all() as Array<{
    user_id: number;
    detection_thresholds: string;
    notification_preferences: string;
    updated_at: string;
  }>;

  for (const st of settingsRows) {
    const pgUserId = userIdMap.get(st.user_id);
    if (!pgUserId) continue;
    await db
      .insert(userSettings)
      .values({
        userId: pgUserId,
        detectionThresholds: JSON.parse(st.detection_thresholds),
        notificationPreferences: JSON.parse(st.notification_preferences),
        updatedAt: new Date(st.updated_at),
      })
      .onConflictDoNothing({ target: userSettings.userId });
  }

  const fileIdMap = new Map<number, number>();
  const fileRows = sqlite.prepare('SELECT * FROM log_files').all() as Array<Record<string, any>>;
  for (const f of fileRows) {
    const pgUserId = userIdMap.get(f.user_id);
    if (!pgUserId) continue;
    const [inserted] = await db
      .insert(logFiles)
      .values({
        userId: pgUserId,
        filename: f.filename,
        fileSize: f.file_size,
        totalLines: f.total_lines,
        processedLines: f.processed_lines,
        skippedLines: f.skipped_lines,
        status: f.status,
        isSimulated: Boolean(f.is_simulated),
        uploadedAt: new Date(f.uploaded_at),
      })
      .returning();
    fileIdMap.set(f.id, inserted.id);
  }

  const eventIdMap = new Map<number, number>();
  const eventRows = sqlite.prepare('SELECT * FROM log_events').all() as Array<Record<string, any>>;
  for (const ev of eventRows) {
    const pgUserId = userIdMap.get(ev.user_id);
    const pgFileId = fileIdMap.get(ev.log_file_id);
    if (!pgUserId || !pgFileId) continue;
    const [inserted] = await db
      .insert(logEvents)
      .values({
        userId: pgUserId,
        logFileId: pgFileId,
        timestamp: ev.timestamp,
        sourceIp: ev.source_ip,
        username: ev.username,
        eventType: ev.event_type,
        logLevel: ev.log_level,
        severity: ev.severity,
        message: ev.message,
        rawLog: ev.raw_log,
        isSimulated: Boolean(ev.is_simulated),
        createdAt: new Date(ev.created_at),
      })
      .returning({ id: logEvents.id });
    eventIdMap.set(ev.id, inserted.id);
  }

  const alertIdMap = new Map<number, number>();
  const alertRows = sqlite.prepare('SELECT * FROM security_alerts').all() as Array<Record<string, any>>;
  for (const al of alertRows) {
    const pgUserId = userIdMap.get(al.user_id);
    if (!pgUserId) continue;
    const rawRel = JSON.parse(al.related_event_ids || '[]') as number[];
    const mappedRel = rawRel.map((id) => eventIdMap.get(id)).filter((id): id is number => Boolean(id));
    const [inserted] = await db
      .insert(securityAlerts)
      .values({
        userId: pgUserId,
        detectionRule: al.detection_rule,
        sourceIp: al.source_ip,
        username: al.username,
        severity: al.severity,
        description: al.description,
        recommendations: JSON.parse(al.recommendations || '[]'),
        relatedEventIds: mappedRel,
        matchingEventCount: al.matching_event_count,
        firstSeen: al.first_seen,
        lastSeen: al.last_seen,
        status: al.status,
        isSimulated: Boolean(al.is_simulated),
        createdAt: new Date(al.created_at),
      })
      .returning({ id: securityAlerts.id });
    alertIdMap.set(al.id, inserted.id);
  }

  const noteRows = sqlite.prepare('SELECT * FROM incident_notes').all() as Array<Record<string, any>>;
  for (const n of noteRows) {
    const pgUserId = userIdMap.get(n.user_id);
    const pgAlertId = alertIdMap.get(n.alert_id);
    if (!pgUserId || !pgAlertId) continue;
    await db.insert(incidentNotes).values({
      alertId: pgAlertId,
      userId: pgUserId,
      note: n.note,
      createdAt: new Date(n.created_at),
    });
  }

  sqlite.close();
  console.log(`Migrated ${sqliteUsers.length} user(s) from SQLite to PostgreSQL safely.`);
}

migrate().catch((err) => {
  console.error('Migration failed:', err);
  process.exit(1);
});
