import type { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export function Table({ className, ...p }: HTMLAttributes<HTMLTableElement>) {
  return (
    <div className="overflow-x-auto">
      <table className={cn("w-full border-collapse text-left text-[13px]", className)} {...p} />
    </div>
  );
}

export function Th({ className, ...p }: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th className={cn("border-b border-line bg-canvas/60 px-4 py-2 text-[11.5px] font-medium uppercase tracking-wide text-muted first:pl-5 last:pr-5", className)} {...p} />;
}

export function Td({ className, ...p }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn("border-b border-line px-4 py-2.5 align-middle first:pl-5 last:pr-5", className)} {...p} />;
}

export function Tr({ className, ...p }: HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={cn("[&:last-child>td]:border-b-0 hover:bg-canvas/50", className)} {...p} />;
}
