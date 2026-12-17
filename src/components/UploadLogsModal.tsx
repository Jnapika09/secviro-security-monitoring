import React, { useEffect, useRef, useState } from 'react';
import { Download, FileText, Trash2, UploadCloud, X } from 'lucide-react';
import { api } from '../services/api';
import type { LogFile, UploadResult } from '../types';
import { formatDateTime } from './SeverityTag';

interface UploadLogsModalProps {
  open: boolean;
  onClose: () => void;
  onSuccess: () => void;
}

const MAX_BYTES = 5 * 1024 * 1024;

export function UploadLogsModal({ open, onClose, onSuccess }: UploadLogsModalProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UploadResult | null>(null);
  const [files, setFiles] = useState<LogFile[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);

  const loadFiles = async () => {
    setLoadingFiles(true);
    try {
      const res = await api.listLogFiles();
      setFiles(res.files);
    } catch {
      // ignore initial history load error
    } finally {
      setLoadingFiles(false);
    }
  };

  useEffect(() => {
    if (open) {
      setError(null);
      setResult(null);
      setProgress(0);
      loadFiles();
    }
  }, [open]);

  if (!open) return null;

  const validateAndUpload = async (file: File) => {
    if (uploading) return;
    setError(null);
    setResult(null);

    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.log') && !lower.endsWith('.txt')) {
      setError('Unsupported file format. Only .log and .txt files are supported.');
      return;
    }
    if (file.size === 0) {
      setError('The selected file is empty.');
      return;
    }
    if (file.size > MAX_BYTES) {
      setError('File exceeds maximum size (5 MB upload limit).');
      return;
    }

    setUploading(true);
    setProgress(10);
    try {
      const res = await api.uploadLogFile(file, (pct) => setProgress(pct));
      setResult(res);
      await loadFiles();
      onSuccess();
    } catch (err: any) {
      setError(err?.message || 'Upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (uploading) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      validateAndUpload(file);
    }
  };

  const handleLoadSample = async () => {
    if (uploading) return;
    setError(null);
    setResult(null);
    setUploading(true);
    setProgress(40);
    try {
      const res = await api.loadSampleDataset();
      setProgress(100);
      setResult(res);
      await loadFiles();
      onSuccess();
    } catch (err: any) {
      setError(err?.message || 'Failed to load simulated sample logs.');
    } finally {
      setUploading(false);
    }
  };

  const handleDeleteFile = async (fileId: number) => {
    try {
      await api.deleteLogFile(fileId);
      await loadFiles();
      onSuccess();
    } catch (err: any) {
      setError(err?.message || 'Unable to delete file.');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#292D2B]/35 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-modal-title"
    >
      <div className="w-full max-w-2xl bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#EAEAE5]">
          <div>
            <h2 id="upload-modal-title" className="text-lg font-semibold text-[#292D2B]">
              Upload Security Logs
            </h2>
            <p className="text-xs text-[#858B86] mt-0.5">
              Accepts .log and .txt files up to 5 MB. Entries are parsed and analyzed deterministically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 text-[#858B86] hover:text-[#292D2B] rounded-lg transition-colors"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-6 space-y-6 max-h-[80vh] overflow-y-auto">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              if (!uploading) setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            onClick={() => {
              if (!uploading) inputRef.current?.click();
            }}
            className={`border border-dashed rounded-lg p-8 text-center transition-colors ${
              uploading
                ? 'cursor-not-allowed opacity-60 border-[#EAEAE5] bg-[#FAF9F6]/60'
                : dragging
                ? 'cursor-pointer border-[#344B42] bg-[#FAF9F6]'
                : 'cursor-pointer border-[#EAEAE5] bg-[#FAF9F6]/60 hover:border-[#A5B4A8]'
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              accept=".log,.txt,text/plain"
              disabled={uploading}
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) validateAndUpload(file);
                e.target.value = '';
              }}
            />
            <UploadCloud className="h-8 w-8 text-[#344B42] mx-auto mb-3" />
            <p className="text-sm font-medium text-[#292D2B]">
              Drag and drop a log file here, or click to browse
            </p>
            <p className="text-xs text-[#858B86] mt-1">
              Supports standard application logs, syslog/SSH logs, JSON lines, and key-value formats
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={handleLoadSample}
                disabled={uploading}
                className="px-4 py-2 text-xs font-medium text-[#344B42] bg-[#FAF9F6] border border-[#EAEAE5] hover:border-[#344B42] rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                Load Simulated Dataset
              </button>
              <a
                href="/api/logs/sample-download"
                download="simulated_security.log"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#344B42] hover:underline whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download sample .log</span>
              </a>
            </div>
            <span className="text-xs text-[#858B86]">Simulated records are clearly labeled</span>
          </div>

          {uploading && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs text-[#292D2B]">
                <span>Ingesting and analyzing log lines...</span>
                <span className="tabular-nums font-mono">{progress}%</span>
              </div>
              <div className="h-1.5 w-full bg-[#EAEAE5] rounded-full overflow-hidden">
                <div
                  className="h-full bg-[#344B42] transition-all duration-200"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          {error && (
            <div className="p-3.5 rounded-lg border border-[#B96B63]/40 bg-[#B96B63]/5 text-xs text-[#B96B63]">
              {error}
            </div>
          )}

          {result && (
            <div className="p-4 rounded-lg border border-[#718C79]/40 bg-[#718C79]/5 space-y-1">
              <p className="text-sm font-medium text-[#292D2B]">
                Processed {result.filename}
                {result.is_simulated ? ' (Simulated Dataset)' : ''}
              </p>
              <p className="text-xs text-[#858B86] tabular-nums">
                {result.processed_lines} parsed lines · {result.skipped_lines} skipped blank lines ·{' '}
                {result.alerts_generated} new security alert(s) created
              </p>
            </div>
          )}

          <div className="border-t border-[#EAEAE5] pt-5">
            <h3 className="text-sm font-semibold text-[#292D2B] mb-3">Upload History</h3>
            {loadingFiles ? (
              <p className="text-xs text-[#858B86]">Loading ingestion history...</p>
            ) : files.length === 0 ? (
              <p className="text-xs text-[#858B86]">No log files uploaded yet.</p>
            ) : (
              <div className="divide-y divide-[#EAEAE5] border border-[#EAEAE5] rounded-lg">
                {files.map((f) => (
                  <div key={f.id} className="flex items-center justify-between gap-4 px-4 py-3 text-xs">
                    <div className="flex items-center gap-3 min-w-0">
                      <FileText className="h-4 w-4 text-[#858B86] shrink-0" />
                      <div className="min-w-0">
                        <p className="font-medium text-[#292D2B] truncate">
                          {f.filename}
                          {f.is_simulated ? ' · Simulated' : ''}
                        </p>
                        <p className="text-[#858B86] tabular-nums">
                          {f.processed_lines} events · {f.skipped_lines} skipped ·{' '}
                          {formatDateTime(f.uploaded_at)}
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeleteFile(f.id)}
                      className="p-1.5 text-[#858B86] hover:text-[#B96B63] transition-colors shrink-0"
                      title="Delete uploaded file and its events"
                      aria-label={`Delete ${f.filename}`}
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
