import { relations } from 'drizzle-orm';
import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  name: text('name').notNull(),
  email: text('email').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const userSettings = pgTable('user_settings', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .notNull()
    .unique()
    .references(() => users.id, { onDelete: 'cascade' }),
  detectionThresholds: jsonb('detection_thresholds').$type<Record<string, any>>().notNull(),
  notificationPreferences: jsonb('notification_preferences').$type<Record<string, any>>().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const logFiles = pgTable(
  'log_files',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    filename: text('filename').notNull(),
    fileSize: integer('file_size').notNull(),
    totalLines: integer('total_lines').notNull(),
    processedLines: integer('processed_lines').notNull(),
    skippedLines: integer('skipped_lines').notNull(),
    status: text('status').notNull().default('processed'),
    isSimulated: boolean('is_simulated').notNull().default(false),
    uploadedAt: timestamp('uploaded_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_log_files_user_uploaded').on(table.userId, table.uploadedAt)],
);

export const logEvents = pgTable(
  'log_events',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    logFileId: integer('log_file_id')
      .notNull()
      .references(() => logFiles.id, { onDelete: 'cascade' }),
    timestamp: text('timestamp'),
    sourceIp: text('source_ip'),
    username: text('username'),
    eventType: text('event_type').notNull(),
    logLevel: text('log_level').notNull(),
    severity: text('severity').notNull(),
    message: text('message').notNull(),
    rawLog: text('raw_log').notNull(),
    isSimulated: boolean('is_simulated').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('idx_log_events_user_file').on(table.userId, table.logFileId),
    index('idx_log_events_user_type').on(table.userId, table.eventType),
    index('idx_log_events_user_severity').on(table.userId, table.severity),
    index('idx_log_events_user_ts').on(table.userId, table.timestamp),
  ],
);

export const securityAlerts = pgTable(
  'security_alerts',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    detectionRule: text('detection_rule').notNull(),
    sourceIp: text('source_ip'),
    username: text('username'),
    severity: text('severity').notNull(),
    description: text('description').notNull(),
    recommendations: jsonb('recommendations').$type<string[]>().notNull(),
    relatedEventIds: jsonb('related_event_ids').$type<number[]>().notNull(),
    matchingEventCount: integer('matching_event_count').notNull(),
    firstSeen: text('first_seen').notNull(),
    lastSeen: text('last_seen').notNull(),
    status: text('status').notNull().default('Open'),
    isSimulated: boolean('is_simulated').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('idx_alerts_user_status_sev').on(table.userId, table.status, table.severity),
    index('idx_alerts_user_last_seen').on(table.userId, table.lastSeen),
  ],
);

export const incidentNotes = pgTable(
  'incident_notes',
  {
    id: serial('id').primaryKey(),
    alertId: integer('alert_id')
      .notNull()
      .references(() => securityAlerts.id, { onDelete: 'cascade' }),
    userId: integer('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    note: text('note').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_notes_alert_user').on(table.alertId, table.userId)],
);

export const usersRelations = relations(users, ({ one, many }) => ({
  settings: one(userSettings, { fields: [users.id], references: [userSettings.userId] }),
  logFiles: many(logFiles),
  logEvents: many(logEvents),
  securityAlerts: many(securityAlerts),
  incidentNotes: many(incidentNotes),
}));

export const logFilesRelations = relations(logFiles, ({ one, many }) => ({
  owner: one(users, { fields: [logFiles.userId], references: [users.id] }),
  events: many(logEvents),
}));

export const logEventsRelations = relations(logEvents, ({ one }) => ({
  owner: one(users, { fields: [logEvents.userId], references: [users.id] }),
  logFile: one(logFiles, { fields: [logEvents.logFileId], references: [logFiles.id] }),
}));

export const securityAlertsRelations = relations(securityAlerts, ({ one, many }) => ({
  owner: one(users, { fields: [securityAlerts.userId], references: [users.id] }),
  notes: many(incidentNotes),
}));

export const incidentNotesRelations = relations(incidentNotes, ({ one }) => ({
  alert: one(securityAlerts, { fields: [incidentNotes.alertId], references: [securityAlerts.id] }),
  owner: one(users, { fields: [incidentNotes.userId], references: [users.id] }),
}));
