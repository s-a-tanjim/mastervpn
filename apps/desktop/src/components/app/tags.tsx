import { Badge } from "@/components/ui/badge";

/** A state that lowers protection. */
export function WarningTag({ children }: { children: React.ReactNode }) {
  return (
    <Badge
      variant="outline"
      className="border-warning-border bg-warning-soft text-warning-foreground"
    >
      {children}
    </Badge>
  );
}

/** The HTTP proxy on the way to the server. */
export function ProxyTag({ endpoint }: { endpoint: string }) {
  return (
    <Badge
      variant="outline"
      className="max-w-full min-w-0 shrink"
      title={endpoint}
    >
      Proxy{" "}
      <span className="truncate font-mono text-[11px] leading-4 tracking-tight">
        {endpoint}
      </span>
    </Badge>
  );
}
