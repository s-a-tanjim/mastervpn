import { useId, type ReactNode } from "react";
import { CircleAlert, TriangleAlert } from "lucide-react";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field";
import { cn } from "@/lib/utils";

/**
 * A labelled control. The label is tied to the control by id, so the
 * description stays out of the control's accessible name.
 */
export function FormField({
  label,
  description,
  className,
  children,
}: {
  label: ReactNode;
  description?: ReactNode;
  className?: string;
  children: (id: string) => ReactNode;
}) {
  const id = useId();
  return (
    <Field className={cn("gap-2", className)}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {children(id)}
      {description && <FieldDescription>{description}</FieldDescription>}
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

/** An error announced to assistive technology as it appears. */
export function FormError({ children }: { children: ReactNode }) {
  return (
    <div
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
