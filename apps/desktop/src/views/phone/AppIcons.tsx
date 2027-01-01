import { AppWindow } from "lucide-react";
import { useAppIcons } from "../RoutingApps";

const SHOWN = 3;

/** The first apps' icons, overlapping; one symbol while there are none. */
export function AppIcons({ ids }: { ids: string[] }) {
  const icons = useAppIcons(ids.slice(0, SHOWN)).filter(
    (icon) => icon !== null,
  );
  if (icons.length === 0) return <AppWindow aria-hidden="true" />;
  return (
    <span className="flex -space-x-2">
      {icons.map((icon, index) => (
        <img
          key={index}
          src={icon}
          alt=""
          className="size-5 rounded-sm bg-card ring-2 ring-card"
        />
      ))}
    </span>
  );
}
