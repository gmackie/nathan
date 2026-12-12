/**
 * Toasts: how Studio reports that a change worked. Errors stay inline, next to what failed.
 *
 *   toast.success("Administrator revoked");
 *   toast.success("Invitation created", "It expires in 7 days.");
 *   toast.error("Could not copy", "Select the value and copy it yourself.");   // only when there is no inline place
 *
 * `toast` can be called from anywhere (an event handler, a promise callback); it needs no hook.
 * <ToastHost> is mounted once by the Studio shell and renders Kumo's toast viewport, a polite live
 * region that screen readers announce and F6 reaches. useAction() calls toast.success for you.
 */
import { createContext, useContext, type ReactNode } from "react";
import { Toasty, createKumoToastManager } from "@cloudflare/kumo/components/toast";

type Manager = ReturnType<typeof createKumoToastManager>;
// Created on first use (a render or a click), never while the Worker module loads.
let manager: Manager | null = null;
const toasts = (): Manager => manager ??= createKumoToastManager();

const add = (variant: "success" | "error" | "info", title: string, description?: string): void => {
  toasts().add({ title, description, variant, ...(variant === "error" ? { priority: "high" as const, timeout: 10_000 } : {}) });
};

export const toast = {
  /** A change was applied. */
  success: (title: string, description?: string) => add("success", title, description),
  /** Something failed and there is no inline place to say so. Announced at once and shown longer. */
  error: (title: string, description?: string) => add("error", title, description),
  /** Neutral news, for example "Copied". */
  info: (title: string, description?: string) => add("info", title, description)
};

const HostContext = createContext(false);

/** True under a <ToastHost>. Without one, callers keep their message on the page. */
export const useToastHost = (): boolean => useContext(HostContext);

/** Mount once, around the app. */
export function ToastHost({ children }: { children?: ReactNode }) {
  return <HostContext.Provider value={true}><Toasty toastManager={toasts()}>{children}</Toasty></HostContext.Provider>;
}
