import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "@/App";
import { initialTheme } from "@/lib/theme";
import "@/index.css";
import "@/fonts.css";

// Theme before the first paint, so the sign-in page and the first loading
// frame match the chosen theme too (the shell takes over once it mounts).
// Only the class: the stored choice is left alone.
document.documentElement.classList.toggle("dark", initialTheme() === "dark");

const root = document.getElementById("root");
if (!root) throw new Error("missing #root");

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
