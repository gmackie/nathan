import { routeHref } from "../../routing.ts";

export type SignInPage = "methods" | "oidc" | "scim" | "domains";

export function signInHref(page: SignInPage, id?: string, tab?: string) {
  return routeHref({ area: "sign-in", page, id, tab });
}

export function signInCrumbs(page: Exclude<SignInPage, "methods">, label: string) {
  return [{ label: "Sign-in", href: routeHref({ area: "sign-in" }) }, { label, href: signInHref(page) }];
}
