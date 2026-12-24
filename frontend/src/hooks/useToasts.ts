import { useCallback, useEffect, useRef, useState } from "react";
import type { ToastItem, ToastType } from "../types";
import { suiteBridge } from "../suiteBridge";

/** 优先交给主控展示，独立运行时管理本地通知的生命周期。 */
export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const timers = useRef(new Map<string, number>());
  useEffect(() => {
    const pending = timers.current;
    return () => {
      pending.forEach((timer) => window.clearTimeout(timer));
      pending.clear();
    };
  }, []);

  const removeToast = useCallback((id: string) => {
    window.clearTimeout(timers.current.get(id));
    timers.current.delete(id);
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const addToast = useCallback(
    (type: ToastType, title: string, message: string) => {
      const deliveredToHost = suiteBridge.notify({ type, title, message });
      if (deliveredToHost) return;

      const id = crypto.randomUUID();
      setToasts((current) => [...current, { id, type, title, message }]);
      timers.current.set(
        id,
        window.setTimeout(() => removeToast(id), 4000),
      );
    },
    [removeToast],
  );

  return { toasts, addToast, removeToast };
}
