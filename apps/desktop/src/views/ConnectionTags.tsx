import type { ProfileRecord } from "../bindings/models";
import { protocolTags } from "../profile";
import { Badge } from "@/components/ui/badge";

/** A saved profile's protocol, and what limits or weakens it. */
export function ConnectionTags({
  profile: { summary, storage },
  unavailable,
}: {
  profile: ProfileRecord;
  /** The tag for a protocol the controller cannot run. */
  unavailable?: string;
}) {
  return (
    <>
      <Badge variant="outline">{summary.protocol}</Badge>
      {protocolTags(summary).map((tag) => (
        <Badge key={tag} variant="secondary">
          {tag}
        </Badge>
      ))}
      {storage === "session" && <Badge variant="secondary">Session only</Badge>}
      {unavailable && <Badge variant="secondary">{unavailable}</Badge>}
    </>
  );
}
