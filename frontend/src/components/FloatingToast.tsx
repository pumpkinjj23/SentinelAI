import React from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export interface FloatingToastProps {
  type?: 'success' | 'error' | 'info';
  message: string | null;
  onClose: () => void;
  actions?: React.ReactNode;
}

/**
 * Persistent viewport-pinned notification toast so alerts/errors remain visible
 * regardless of the user's vertical scroll position.
 */
export const FloatingToast: React.FC<FloatingToastProps> = ({
  type = 'success',
  message,
  onClose,
  actions,
}) => {
  if (!message) return null;

  const palette =
    type === 'error'
      ? 'bg-rose-50 dark:bg-slate-900 border-rose-500 text-rose-950 dark:text-rose-200'
      : type === 'info'
      ? 'bg-blue-50 dark:bg-slate-900 border-blue-500 text-blue-950 dark:text-blue-200'
      : 'bg-emerald-50 dark:bg-slate-900 border-emerald-500 text-emerald-950 dark:text-emerald-200';

  const Icon =
    type === 'error' ? AlertCircle : type === 'info' ? Info : CheckCircle2;

  const iconColor =
    type === 'error'
      ? 'text-rose-600 dark:text-rose-400'
      : type === 'info'
      ? 'text-blue-600 dark:text-blue-400'
      : 'text-emerald-600 dark:text-emerald-400';

  return (
    <div
      role={type === 'error' ? 'alert' : 'status'}
      aria-live={type === 'error' ? 'assertive' : 'polite'}
      className={`fixed top-24 right-4 sm:right-8 z-50 max-w-md w-[calc(100vw-2rem)] sm:w-auto border-2 shadow-2xl rounded-2xl px-4 py-3 flex items-start gap-3 ${palette}`}
    >
      <Icon className={`w-5 h-5 shrink-0 mt-0.5 ${iconColor}`} />
      <div className="min-w-0 flex-1 space-y-1.5">
        <div className="text-xs font-extrabold leading-relaxed">{message}</div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      <button
        type="button"
        aria-label="ปิดการแจ้งเตือน"
        onClick={onClose}
        className="p-1 rounded-lg hover:bg-black/10 dark:hover:bg-white/10 cursor-pointer shrink-0"
      >
        <X className="w-4 h-4" />
      </button>
    </div>
  );
};
