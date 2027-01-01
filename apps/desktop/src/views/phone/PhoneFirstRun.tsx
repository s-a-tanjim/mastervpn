import {
  ClipboardPaste,
  FileUp,
  Plus,
  QrCode,
  Server,
  type LucideIcon,
} from "lucide-react";
import logo from "../../../../../docs/images/logo-with-name.svg";
import logoDark from "../../../../../docs/images/logo-with-name-dark.svg";
import type { RuntimeStatus } from "../../bindings/models";
import { isDesktop } from "../../bridge";
import { offeredProtocols } from "../../RemoteAccessForm";
import { SetupProblems } from "../FirstRun";
import { PhoneDock } from "./PhoneDock";
import { Button } from "@/components/ui/button";

/** What the import dialog takes here. */
function importWays(status: RuntimeStatus | null) {
  const supported = status?.supportedProtocols ?? [];
  const servers = offeredProtocols(true, supported);
  const ways: { icon: LucideIcon; title: string; detail: string }[] = [
    {
      icon: FileUp,
      title: "Choose files",
      detail: supported.includes("OpenVPN")
        ? "WireGuard .conf, OpenVPN .ovpn"
        : "WireGuard .conf",
    },
    {
      icon: QrCode,
      title: "Scan QR code",
      detail: "WireGuard configuration",
    },
    { icon: ClipboardPaste, title: "Paste", detail: "Configuration text" },
  ];
  if (servers.length > 0)
    ways.push({
      icon: Server,
      title: "Add server",
      detail: servers.join(", "),
    });
  return ways;
}

/** Home before there is a connection. Every way in opens the import dialog. */
export function PhoneFirstRun({
  status,
  pending,
  onImport,
  onDiagnostics,
}: {
  status: RuntimeStatus | null;
  pending: boolean;
  onImport: () => void;
  onDiagnostics: () => void;
}) {
  const disabled = pending || !isDesktop();
  return (
    <section
      aria-label="Getting started"
      className="flex flex-1 flex-col gap-4 px-1"
    >
      <div className="grid flex-1 content-center justify-items-start gap-5 py-6">
        <img src={logo} alt="Pyxis VPN" className="h-9 dark:hidden" />
        <img src={logoDark} alt="Pyxis VPN" className="hidden h-9 dark:block" />
        <h2 className="text-3xl leading-9 font-semibold tracking-tight">
          No connection yet
        </h2>
      </div>
      <SetupProblems status={status} onDiagnostics={onDiagnostics} />
      <ul className="divide-y border-y">
        {importWays(status).map(({ icon: Icon, title, detail }) => (
          <li key={title}>
            <button
              type="button"
              disabled={disabled}
              className="flex min-h-14 w-full items-center gap-3 rounded-sm py-2 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-50"
              onClick={onImport}
            >
              <Icon
                aria-hidden="true"
                className="size-5 shrink-0 text-muted-foreground"
              />
              <span className="grid min-w-0 flex-1">
                <span className="text-sm leading-5 font-medium">{title}</span>
                <span className="truncate text-xs text-muted-foreground">
                  {detail}
                </span>
              </span>
            </button>
          </li>
        ))}
      </ul>
      <PhoneDock>
        <Button
          className="h-12 flex-1 text-base"
          disabled={disabled}
          onClick={onImport}
        >
          <Plus />
          Add a connection
        </Button>
      </PhoneDock>
    </section>
  );
}
