import type { ReactNode } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { Form, Row } from "../../kit.tsx";

export function CatalogDialog({ title, description, busy, valid = true, onClose, onSubmit, children }: {
  title: string;
  description: string;
  busy: boolean;
  valid?: boolean;
  onClose: () => void;
  onSubmit: () => void;
  children: ReactNode;
}) {
  return <Dialog.Root open onOpenChange={open => { if (!open && !busy) onClose(); }}>
    <Dialog size="lg" className="nathan-studio-dialog">
      <Form onSubmit={() => { if (valid && !busy) onSubmit(); }}>
        <Dialog.Title className="nathan-studio-section-title">{title}</Dialog.Title>
        <Dialog.Description className="nathan-studio-muted">{description}</Dialog.Description>
        {children}
        <Row><Button type="submit" variant="primary" disabled={!valid || busy}>{busy ? "Saving…" : "Save"}</Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>Cancel</Button></Row>
      </Form>
    </Dialog>
  </Dialog.Root>;
}
