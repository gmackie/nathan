/**
 * The "⋯" menu on a row or a record: every action on something that already exists lives here,
 * never in a form that asks for its ID.
 *
 *   <RowMenu label={"Actions for " + admin.email} actions={[
 *     { label: "Open person", href: routeHref({ area: "people", page: "directory", id: admin.id }) },
 *     { label: "Revoke administrator", destructive: true, onSelect: () => revoke(admin) }
 *   ]} />
 *
 * `label` names the button for screen readers, so say which row it belongs to. Falsy entries are
 * skipped (`cond && { … }`), and no menu is rendered when nothing is left. Keyboard: Enter or
 * Space opens it, the arrow keys move, Escape closes it and returns focus to the button.
 */
import { Button } from "@cloudflare/kumo/components/button";
import { DropdownMenu } from "@cloudflare/kumo/components/dropdown";
import { DotsThree } from "@phosphor-icons/react/dist/ssr/DotsThree";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";

export interface RowAction {
  label: string;
  /** Runs the action. Give `href` instead for a plain link. */
  onSelect?: () => void;
  href?: string;
  /** Removes access or cannot be undone: shown in the danger colour, after a separator. */
  destructive?: boolean;
  disabled?: boolean;
}

const iconButtonProps = { variant: "ghost", size: "sm", "shape": "square" } as const;

export function RowMenu({ label, actions }: { label: string; actions: readonly (RowAction | null | undefined | false)[] }) {
  const items = actions.filter((a): a is RowAction => Boolean(a));

  if (!items.length) return null;
  const firstDestructive = items.findIndex(a => a.destructive);

  return (
    <DropdownMenu>
      <DropdownMenu.Trigger render={<Button {...iconButtonProps} aria-label={label}
        icon={<DotsThree size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />} />} />
      <DropdownMenu.Content align="end">
        {items.map((action, i) => [
          i === firstDestructive && i > 0 ? <DropdownMenu.Separator key={"separator-" + i} /> : null,
          action.href
            ? <DropdownMenu.LinkItem key={i} href={action.href} variant={action.destructive ? "danger" : "default"}>{action.label}</DropdownMenu.LinkItem>
            : <DropdownMenu.Item key={i} disabled={action.disabled} variant={action.destructive ? "danger" : "default"}
              onClick={() => action.onSelect?.()}>{action.label}</DropdownMenu.Item>
        ])}
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}
