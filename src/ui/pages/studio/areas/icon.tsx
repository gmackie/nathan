/** A Phosphor icon in the shape the sidebar and the command palette take. Regular weight, as DESIGN.md asks. */
import type { Icon } from "@phosphor-icons/react";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import type { AreaIcon } from "./types.ts";

export const areaIcon = (Glyph: Icon): AreaIcon => function AreaGlyph({ className }) {
  return <Glyph size={ICON_SIZE} weight={ICON_WEIGHT} className={className} {...iconA11y()} />;
};
