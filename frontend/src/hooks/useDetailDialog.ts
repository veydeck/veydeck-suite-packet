import { useEffect, useRef, useState } from "react";

/** 弹窗关闭或切换文件后使旧请求失效，失败时只重试当前记录。 */
export function useDetailDialog<T>(fileId: string | undefined) {
  const [visible, setVisible] = useState(false);
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<T | null>(null);
  const sequence = useRef(0);
  const retry = useRef<() => void>(() => {});

  /** 丢弃已关闭或已卸载弹窗的在途结果。 */
  function invalidate() {
    sequence.current++;
  }

  /** 关闭弹窗并释放引用，防止旧数据出现在下次打开的窗口中。 */
  function close() {
    invalidate();
    setVisible(false);
    setLoading(false);
    setData(null);
    retry.current = () => {};
  }

  useEffect(() => {
    close();
    return invalidate;
  }, [fileId]);

  /** 仅当前可见请求可以更新界面或发送错误通知。 */
  async function open(read: () => Promise<T>, report: (error: Error) => void) {
    const active = ++sequence.current;
    retry.current = () => void open(read, report);
    setVisible(true);
    setData(null);
    setLoading(true);
    try {
      const value = await read();
      if (active === sequence.current) setData(value);
    } catch (error) {
      if (active === sequence.current) report(error as Error);
    } finally {
      if (active === sequence.current) setLoading(false);
    }
  }
  return { visible, loading, data, open, close, retry: () => retry.current() };
}
