import { useEffect, useId, useRef, type ReactNode } from "react";
import { CircleAlert, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field";
import { cn } from "@/lib/utils";

/** Spread on a control whose value is refused, to tie it to its error. */
export type Refused = { "aria-invalid"?: true; "aria-describedby"?: string };

/**
 * A labelled control. The label is tied to the control by id, so the
 * description stays out of the control's accessible name.
 */
export function FormField({
  label,
  tag,
  description,
  error,
  className,
  children,
}: {
  label: ReactNode;
  /** A qualifier of the choice, beside the label and not part of it. */
  tag?: string;
  description?: ReactNode;
  /** What is wrong with the value. */
  error?: string;
  className?: string;
  children: (id: string, refused: Refused) => ReactNode;
}) {
  const id = useId();
  const errorId = `${id}-error`;
  return (
    <Field className={cn("gap-2", className)}>
      {tag ? (
        <div className="flex items-center gap-2">
          <FieldLabel htmlFor={id}>{label}</FieldLabel>
          <Badge variant="secondary" className="-my-1">
            {tag}
          </Badge>
        </div>
      ) : (
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
      )}
      {children(
        id,
        error ? { "aria-invalid": true, "aria-describedby": errorId } : {},
      )}
      {description && <FieldDescription>{description}</FieldDescription>}
      <FieldError id={errorId} className="text-[13px]">
        {error}
      </FieldError>
    </Field>
  );
}

/** Supporting copy under a form section. */
export function HelpText({ className, ...props }: React.ComponentProps<"p">) {
  return (
    <p
      className={cn(
        "text-[13px] leading-relaxed text-muted-foreground",
        className,
      )}
      {...props}
    />
  );
}

/** An error announced to assistive technology, and scrolled to, as it appears. */
export function FormError({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollIntoView({ block: "nearest" });
  }, [children]);
  return (
    <div
      ref={ref}
      data-slot="alert"
      className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive-soft px-3.5 py-2.5 text-sm text-destructive"
    >
      <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <p className="min-w-0 flex-1 [overflow-wrap:anywhere]" role="alert">
        {children}
      </p>
    </div>
  );
}

/** A caution shown inline in a form or panel. */
export function FormWarning({
  children,
  role,
}: {
  children: ReactNode;
  role?: "alert" | "status";
}) {
  return (
    <div
      data-slot="alert"
      className="flex items-start gap-2.5 rounded-lg border border-warning-border bg-warning-soft px-3.5 py-2.5 text-sm text-warning-foreground"
    >
      <TriangleAlert
        className="mt-0.5 size-4 shrink-0 text-warning"
        aria-hidden="true"
      />
      <p className="min-w-0 flex-1 [overflow-wrap:anywhere]" role={role}>
        {children}
      </p>
    </div>
  );
}

/** A checkbox presented as a selectable card, with optional detail. */
export function CheckboxCard({
  checked,
  disabled,
  onCheckedChange,
  icon,
  title,
  description,
  consent = false,
}: {
  checked: boolean;
  disabled?: boolean;
  onCheckedChange: (checked: boolean) => void;
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  /** A risk the user must accept: tinted as a caution until it is checked. */
  consent?: boolean;
}) {
  const id = useId();
  return (
    <FieldLabel
      htmlFor={id}
      className={cn(
        "font-normal",
        consent &&
          !checked &&
          "border-warning-border bg-warning-soft [&_[data-slot=field-description]]:text-warning-foreground",
      )}
    >
      <Field orientation="horizontal" className="items-start gap-3 p-3!">
        <Checkbox
          id={id}
          checked={checked}
          disabled={disabled}
          onCheckedChange={(value) => onCheckedChange(value === true)}
          className="mt-0.5"
        />
        {icon && (
          <span className="mt-px text-muted-foreground [&_svg]:size-4.5">
            {icon}
          </span>
        )}
        <FieldContent className="gap-0.5">
          <FieldTitle className="text-sm font-medium">{title}</FieldTitle>
          {description && (
            <FieldDescription className="text-xs">
              {description}
            </FieldDescription>
          )}
        </FieldContent>
      </Field>
    </FieldLabel>
  );
}
