import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardAction,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { cn } from "@/lib/utils";

/** shadcn dashboard "section card": label, headline value, badge, footer. */
export function StatCard({
  label,
  value,
  badge,
  footer,
  className,
  ...props
}: {
  label: ReactNode;
  value: ReactNode;
  badge?: ReactNode;
  footer?: ReactNode;
  className?: string;
} & Omit<React.ComponentProps<"div">, "children">) {
  return (
    <Card className={cn("@container/card gap-4", className)} {...props}>
      <CardHeader>
        <CardDescription>{label}</CardDescription>
        <CardTitle className="col-span-full flex min-w-0 items-center gap-2 text-2xl leading-tight font-semibold tabular-nums @[250px]/card:text-3xl">
          {value}
        </CardTitle>
        {badge && (
          <CardAction className="row-span-1">
            <Badge variant="outline" className="tabular-nums">
              {badge}
            </Badge>
          </CardAction>
        )}
      </CardHeader>
      {footer && (
        <CardFooter className="flex-col items-start gap-1 text-sm text-muted-foreground [overflow-wrap:anywhere]">
          {footer}
        </CardFooter>
      )}
    </Card>
  );
}
