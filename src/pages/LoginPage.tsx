import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export function LoginPage() {
  const { signInWithGoogle } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleGoogleSignIn = async () => {
    if (submitting) return;
    setError(null);
    setSubmitting(true);
    try {
      await signInWithGoogle();
      navigate('/');
    } catch (err: any) {
      const code = err?.code || '';
      if (code === 'auth/popup-closed-by-user') {
        setError('Sign-in was cancelled before completion.');
      } else {
        setError(err?.message || 'Unable to sign in with Google.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#FAF9F6] flex flex-col justify-center px-4 py-12">
      <div className="w-full max-w-md mx-auto">
        <div className="mb-8 text-center">
          <div className="inline-flex items-center gap-2 text-[#344B42] mb-3">
            <Shield className="h-5 w-5" strokeWidth={1.75} />
            <span className="font-display text-xl font-bold tracking-tight">LogWatch</span>
          </div>
          <h1 className="text-2xl font-semibold text-[#292D2B] text-balance">
            Sign in to your workspace
          </h1>
          <p className="text-sm text-[#858B86] mt-1.5">
            Monitor uploaded system logs and investigate deterministic security alerts with isolated
            cloud storage.
          </p>
        </div>

        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-7 space-y-5">
          {error && (
            <div className="p-3.5 rounded-lg border border-[#B96B63]/40 bg-[#B96B63]/5 text-xs text-[#B96B63]">
              {error}
            </div>
          )}

          <button
            type="button"
            onClick={handleGoogleSignIn}
            disabled={submitting}
            className="w-full py-2.5 px-4 text-sm font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors disabled:opacity-50 flex items-center justify-center gap-2.5"
          >
            <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
              <path
                fill="currentColor"
                d="M21.35 11.1h-9.17v2.73h6.51c-.33 3.81-3.5 5.44-6.5 5.44C8.36 19.27 5 16.25 5 12c0-4.1 3.2-7.27 7.2-7.27c3.09 0 4.9 1.97 4.9 1.97L19 4.72S16.56 2 12.1 2C6.42 2 2.03 6.8 2.03 12c0 5.05 4.13 10 10.22 10c5.35 0 9.25-3.67 9.25-9.09c0-1.15-.15-1.81-.15-1.81Z"
              />
            </svg>
            <span>{submitting ? 'Signing in...' : 'Continue with Google'}</span>
          </button>

          <p className="text-xs text-center text-[#858B86]">
            Each account maintains isolated log files, security alerts, incident notes, and custom
            detection thresholds.
          </p>
        </div>
      </div>
    </div>
  );
}
