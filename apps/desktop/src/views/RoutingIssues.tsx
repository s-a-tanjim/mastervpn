import { CircleAlert } from "lucide-react";
import type { MapIssue } from "../routing-plan";

export function Issues({
  issues,
  onFix,
  inline = false,
}: {
  issues: MapIssue[];
  onFix?: (issue: MapIssue) => void;
  /** Under the field it is about, rather than at the foot of the card. */
  inline?: boolean;
}) {
  return issues.map((issue) => (
    <div
      className="routing-issue"
      data-inline={inline ? "" : undefined}
      data-blocking={issue.blocking ? "" : undefined}
      key={issue.message}
    >
      <CircleAlert size={14} />
      <p>
        {issue.message}
        {issue.fix && onFix && (
          <>
            {" "}
            <button
              className="font-medium underline underline-offset-3 hover:no-underline"
              onClick={() => onFix(issue)}
            >
              {issue.fix.label}
            </button>
          </>
        )}
      </p>
    </div>
  ));
}
