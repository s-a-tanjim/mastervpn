import { AlertTriangle, Ban, Check, MoreHorizontal } from "lucide-react";
import type { CheckState } from "./bindings/models";

export function ReadinessRow({
  title,
  detail,
  state,
}: {
  title: string;
  detail: string;
  state: CheckState;
}) {
  const detected = state === "detected";
  const label = {
    detected: "Detected",
    missing: "Missing",
    unverified: "Unverified",
    denied: "Access denied",
    blocked: "Blocked",
  }[state];
  const Icon =
    state === "detected"
      ? Check
      : state === "missing"
        ? AlertTriangle
        : state === "denied" || state === "blocked"
          ? Ban
          : MoreHorizontal;
  return (
    <div className="diagnostic-row">
      <div
        className={`diagnostic-icon ${detected ? "ready" : `state-${state}`}`}
        aria-hidden="true"
      >
        <Icon size={15} />
      </div>
      <div className="diagnostic-copy">
        <h3>{title}</h3>
        <p>{detail}</p>
      </div>
      <span className={`pill ${detected ? "ready" : `state-${state}`}`}>
        {label}
      </span>
    </div>
  );
}
