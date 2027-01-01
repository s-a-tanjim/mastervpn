import { Badge } from "@/components/ui/badge";

/** The version of the running app, and a tag on a development build. */
export function AppVersion({ version }: { version?: string }) {
  return (
    <span className="flex items-center gap-2">
      <span className="network-value">v{version ?? "0.3.1"}</span>
      {import.meta.env.DEV && (
        <Badge variant="secondary" className="text-[10px]">
          Development
        </Badge>
      )}
    </span>
  );
}
