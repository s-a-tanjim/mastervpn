import { Fragment, useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { errorMessage } from "../../bridge";
import { writeClipboard } from "../../CopyDiagnostics";
import type { InstallPlan } from "../../connection";
import { Chips } from "@/components/app/chips";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** Copies the whole command on one line; "Copied" for two seconds. */
export function CopyCommandButton({
  command,
  size = "xs",
}: {
  command: string;
  size?: "xs" | "sm";
}) {
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <Button
      type="button"
      variant="outline"
      size={size}
      // Fixed width, so "Copied" does not move the command beside it.
      className="min-w-[10.5rem] shrink-0"
      title={error || undefined}
      onClick={() => {
        setError("");
        writeClipboard(Promise.resolve(command)).then(
          () => {
            setCopied(true);
            clearTimeout(timer.current);
            timer.current = setTimeout(() => setCopied(false), 2000);
          },
          (err: unknown) => {
            setCopied(false);
            setError(errorMessage(err));
          },
        );
      }}
    >
      {copied ? <Check /> : <Copy />}
      {copied ? "Copied" : "Copy install command"}
      <span role="status" className="sr-only">
        {copied ? "Install command copied" : ""}
      </span>
      {error && (
        <span role="alert" className="sr-only">
          {error}
        </span>
      )}
    </Button>
  );
}

/**
 * One panel: the command, one line per step, with the package names as the
 * only full-contrast text; below it, why the services stop, and the copy
 * button.
 */
export function InstallCommand({
  plan,
  id,
}: {
  plan: InstallPlan;
  id?: string;
}) {
  const packages = new Set(plan.packages);
  return (
    <div id={id} className="overflow-hidden rounded-md border bg-muted/50">
      <div className="grid gap-0.5 px-3 py-2.5 font-mono text-xs leading-relaxed text-muted-foreground">
        {plan.steps.map((step, line) => (
          // Hanging indent: a wrapped step reads as one line.
          <code key={step} className="block -indent-4 pl-4">
            {step.split(" ").map((word, index) => (
              <Fragment key={index}>
                {index > 0 && " "}
                {/* Only the install step names packages; `xl2tpd` is also a service. */}
                {line === 0 && packages.has(word) ? (
                  <span className="font-medium whitespace-nowrap text-foreground">
                    {word}
                  </span>
                ) : (
                  word
                )}
              </Fragment>
            ))}
          </code>
        ))}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-t bg-card px-3 py-2">
        <p className="text-xs text-muted-foreground">
          {plan.services.length > 0 &&
            `Leaves the system ${plan.services.join(" and ")} ${
              plan.services.length > 1 ? "services" : "service"
            } off; MasterVPN runs its own.`}
        </p>
        <CopyCommandButton command={plan.command} />
      </div>
    </div>
  );
}

/**
 * Compact form for dialogs and Diagnostics: the packages as chips and a copy
 * button; the command itself is not shown.
 */
export function MissingPackages({
  plan,
  tag,
  className,
}: {
  plan: InstallPlan;
  tag?: string;
  className?: string;
}) {
  const chips = (
    <Chips
      values={plan.packages}
      className={cn(
        "[&>li]:max-w-full [&>li]:whitespace-nowrap",
        tag && "col-span-2 row-start-2",
      )}
    />
  );
  return tag ? (
    <div
      className={cn("grid grid-cols-[1fr_auto] items-center gap-2", className)}
    >
      <Badge variant="secondary" className="justify-self-start">
        {tag}
      </Badge>
      {chips}
      <div className="col-start-2 row-start-1">
        <CopyCommandButton command={plan.command} />
      </div>
    </div>
  ) : (
    // Narrow columns (Diagnostics): the names as one wrapping line, as typed
    // after `apt install`; chips there would stack one per line.
    <div className={cn("grid justify-items-start gap-1.5", className)}>
      <p className="network-value leading-relaxed text-foreground">
        {plan.packages.map((name, index) => (
          <Fragment key={name}>
            {index > 0 && " "}
            <span className="whitespace-nowrap">{name}</span>
          </Fragment>
        ))}
      </p>
      <CopyCommandButton command={plan.command} />
    </div>
  );
}
