"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Bell } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/hooks/use-api";
import type { Notification } from "@/types/api";
import { cn, relativeTime } from "@/lib/utils";

export function NotificationsMenu({ slug }: { slug: string }) {
  const { data, reload } = useApi<{ items: Notification[]; unread: number }>(`/orgs/${slug}/notifications`, { pollMs: 30000 });
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  async function markAll() {
    await api(`/orgs/${slug}/notifications/read`, { method: "POST", body: {} });
    reload();
  }

  const unread = data?.unread ?? 0;
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen((v) => !v)} className="relative grid size-8 place-items-center rounded-md text-ink-2 hover:bg-black/5" aria-label={`Notifications${unread ? `, ${unread} unread` : ""}`} aria-expanded={open}>
        <Bell className="size-4" />
        {unread > 0 && <span className="absolute right-1 top-1 size-2 rounded-full bg-bad" aria-hidden />}
      </button>
      {open && (
        <div className="absolute right-0 z-30 mt-1 w-80 overflow-hidden rounded-lg border border-line bg-surface shadow-lg">
          <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
            <span className="text-sm font-semibold">Notifications</span>
            {unread > 0 && <button onClick={() => void markAll()} className="text-xs font-medium text-accent hover:underline">Mark all read</button>}
          </div>
          <ul className="max-h-96 divide-y divide-line overflow-y-auto">
            {!data?.items.length && <li className="px-4 py-8 text-center text-[13px] text-muted">Nothing yet.</li>}
            {data?.items.map((n) => (
              <li key={n.id} className={cn("px-4 py-2.5", !n.read_at && "bg-accent-soft/40")}>
                <Link href={n.link || "#"} onClick={() => setOpen(false)} className="block">
                  <div className="text-[13px] font-medium text-ink">{n.title}</div>
                  {n.body && <div className="mt-0.5 line-clamp-2 text-xs text-muted">{n.body}</div>}
                  <div className="mt-1 text-[11px] text-muted">{relativeTime(n.created_at)}</div>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
