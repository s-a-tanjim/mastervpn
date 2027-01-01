import { RefreshCw } from "lucide-react";
import type { ProfileLoadState } from "./FirstRun";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

/** In place of the connection until the saved profiles are read. */
export function ProfilesLoading({
  state,
  pending,
  onRetry,
}: {
  state: ProfileLoadState;
  pending: boolean;
  onRetry: () => void;
}) {
  return (
    <Card
      className="items-start gap-4 px-6"
      role="region"
      aria-label="Saved profiles"
    >
      <p role="status" className="text-sm text-muted-foreground">
        {state === "loading"
          ? "Loading saved profiles…"
          : "Saved profiles could not be loaded. Retry before adding your first connection."}
      </p>
      {state === "failed" && (
        <Button
          variant="outline"
          size="sm"
          disabled={pending}
          onClick={onRetry}
        >
          <RefreshCw />
          Retry profile loading
        </Button>
      )}
    </Card>
  );
}
