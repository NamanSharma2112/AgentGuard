import { cn } from "@/lib/utils";

export function Logo({ className, dark }: { className?: string; dark?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2 font-semibold tracking-tight", dark ? "text-white" : "text-ink", className)}>
      <svg viewBox="0 0 24 24" className="size-5" aria-hidden>
        <path d="M12 2.5 4 5.5v6.2c0 4.6 3.3 8.6 8 9.8 4.7-1.2 8-5.2 8-9.8V5.5l-8-3Z" fill="currentColor" opacity=".14" />
        <path d="M12 2.5 4 5.5v6.2c0 4.6 3.3 8.6 8 9.8 4.7-1.2 8-5.2 8-9.8V5.5l-8-3Z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
        <path d="m8.5 12 2.4 2.4 4.6-4.8" fill="none" stroke={dark ? "#7fd1ae" : "#1f5f4a"} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      AgentGuard <span className={cn("font-normal", dark ? "text-shell-text" : "text-muted")}>Cloud</span>
    </span>
  );
}
