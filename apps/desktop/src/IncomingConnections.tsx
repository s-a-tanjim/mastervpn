import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { CheckboxCard, FormError } from "@/components/app/form-field";
import { errorMessage } from "./bridge";
import {
  loadIncomingEnabled,
  loadProfileIncoming,
  storeProfileIncoming,
} from "./incoming-access";

/** A profile's own choice, in its connect dialog. */
export function IncomingConnections({
  profileId,
  disabled,
}: {
  profileId: string;
  disabled: boolean;
}) {
  const [allowed, setAllowed] = useState(() => loadProfileIncoming(profileId));
  const [error, setError] = useState("");
  const enabled = loadIncomingEnabled();
  return (
    <>
      <CheckboxCard
        checked={allowed}
        disabled={disabled || !enabled}
        onCheckedChange={(value) => {
          try {
            storeProfileIncoming(profileId, value);
            setAllowed(value);
            setError("");
          } catch (error) {
            setError(errorMessage(error));
          }
        }}
        title={
          <>
            Allow incoming connections
            {!enabled && <Badge variant="secondary">Off in Settings</Badge>}
          </>
        }
        description="Others on the VPN can reach services on this computer."
      />
      {error && <FormError>{error}</FormError>}
    </>
  );
}
