import { useState } from "react";
import { ArrowLeft } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { FormError, FormField } from "@/components/app/form-field";
import { ModalDescription, ModalFooter } from "./Modal";
import type { MaterialKind } from "./bindings/models";
import {
  MATERIAL_EXTENSIONS,
  materialLabel,
  type MaterialFiles,
} from "./profile";
import { usePhone } from "./platform";

function listRoles(required: MaterialKind[]) {
  const names = required.map((kind) => materialLabel[kind].toLowerCase());
  return names.length < 2
    ? names.join("")
    : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

export function MaterialPicker({
  required,
  busy,
  error,
  onBack,
  onContinue,
  onContinueAll,
}: {
  required: MaterialKind[];
  busy: boolean;
  error: string;
  onBack: () => void;
  onContinue: (files: MaterialFiles) => void;
  onContinueAll: (files: File[]) => void;
}) {
  const accept = usePhone() ? undefined : MATERIAL_EXTENSIONS;
  const [separate, setSeparate] = useState(false);
  const [files, setFiles] = useState<MaterialFiles>({});
  const [all, setAll] = useState<File[]>([]);
  const ready = separate
    ? required.every((kind) => files[kind])
    : all.length > 0;
  return (
    <form
      className="grid gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (separate) onContinue(files);
        else onContinueAll(all);
      }}
    >
      <ModalDescription>
        This profile needs its {listRoles(required)}.
      </ModalDescription>
      {separate ? (
        required.map((kind, index) => (
          <FormField
            key={kind}
            label={materialLabel[kind]}
            description={
              kind === "tlsAuth" || kind === "tlsCrypt"
                ? "OpenVPN static key file."
                : "Unencrypted PEM text. Select the file for this role."
            }
          >
            {(id) => (
              <Input
                id={id}
                type="file"
                accept={accept}
                autoFocus={index === 0}
                disabled={busy}
                required
                onChange={(event) =>
                  setFiles((current) => ({
                    ...current,
                    [kind]: event.target.files?.[0],
                  }))
                }
              />
            )}
          </FormField>
        ))
      ) : (
        <FormField
          label="Certificate and key files"
          description="Select them all at once. MasterVPN works out which file is which from its contents."
        >
          {(id) => (
            <Input
              id={id}
              type="file"
              accept={accept}
              multiple
              autoFocus
              disabled={busy}
              required
              onChange={(event) => setAll([...(event.target.files ?? [])])}
            />
          )}
        </FormField>
      )}
      <Button
        type="button"
        variant="link"
        className="h-auto justify-self-start p-0"
        disabled={busy}
        onClick={() => setSeparate((value) => !value)}
      >
        {separate ? "Select all files at once" : "Choose each file separately"}
      </Button>
      {error && <FormError>{error}</FormError>}
      <ModalFooter className="sm:justify-between">
        <Button type="button" variant="ghost" disabled={busy} onClick={onBack}>
          <ArrowLeft />
          Choose another profile
        </Button>
        <Button disabled={busy || !ready}>
          {busy && <Spinner />}Review combined profile
        </Button>
      </ModalFooter>
    </form>
  );
}
