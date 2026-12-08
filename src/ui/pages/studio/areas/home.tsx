/**
 * Home: where Studio opens. What needs attention, the administrator's own setup, and the most
 * common starting points.
 *
 * Everything this area shows is declared here; its page is in ./home/.
 */
import { House } from "@phosphor-icons/react/dist/ssr/House";
import { areaIcon } from "./icon.tsx";
import { HomePage } from "./home/HomePage.tsx";
import type { StudioArea } from "./types.ts";

export const homeArea: StudioArea = {
  id: "home", label: "Home", icon: areaIcon(House),
  pages: [
    { id: "start", label: "Home", icon: areaIcon(House), keywords: "needs attention start here setup", render: ctx => <HomePage email={ctx.email} notice={ctx.notice} openPalette={ctx.openPalette} /> }
  ]
};
