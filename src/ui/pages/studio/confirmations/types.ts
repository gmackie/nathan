/** One confirmation dialog. See ../confirmations.ts. */
export interface Confirmation {
  title: string;
  /** The consequence, shown in the dialog. */
  question: string;
  /** The exact `confirm` value the service expects, if any. */
  phrase?: string;
  /** The administrator must type `phrase` themselves. */
  typed?: boolean;
  /** Irreversible or access-removing: the confirm button is destructive. */
  destructive?: boolean;
  confirmLabel?: string;
}
