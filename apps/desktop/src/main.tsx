import React from "react";
import ReactDOM from "react-dom/client";
import { App } from "./App";
import { refuseDrops } from "./drops";
import { restoreSavedSettings } from "./saved-settings";
// Fonts are bundled locally: the app's CSP only allows same-origin resources.
import "@fontsource-variable/geist/wght.css";
import "@fontsource-variable/geist-mono/wght.css";
import "./index.css";

refuseDrops(window);
void restoreSavedSettings().then(() =>
  ReactDOM.createRoot(document.getElementById("root")!).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  ),
);
