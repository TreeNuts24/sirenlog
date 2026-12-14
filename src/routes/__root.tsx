import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { AuthProvider } from "@/lib/auth/provider";
import { PreviewHostBridge } from "@/components/preview-host-bridge";
import { SessionProvider } from "@/components/siren/state";
import { Shell } from "@/components/siren/chrome";
import appCss from "../styles.css?url";

const THEME_BOOT = `try{var t=localStorage.getItem("sirenlog.theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t);}catch(e){}`;

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Sirenlog" },
      {
        name: "description",
        content:
          "Triage a fictional company's security alerts in your browser. No install, no login.",
      },
      { name: "theme-color", content: "#8d4318" },
    ],
    links: [
      { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" },
      { rel: "stylesheet", href: appCss },
      { rel: "manifest", href: "/__grok/manifest.webmanifest" },
      { rel: "apple-touch-icon", href: "/__grok/icon-180.png" },
    ],
  }),
  component: RootComponent,
  notFoundComponent: NotFound,
});

function RootComponent() {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
        <HeadContent />
      </head>
      <body>
        <PreviewHostBridge />
        <AuthProvider>
          <SessionProvider>
            <Shell>
              <Outlet />
            </Shell>
          </SessionProvider>
        </AuthProvider>
        <Scripts />
      </body>
    </html>
  );
}

function NotFound() {
  return (
    <section>
      <meta name="robots" content="noindex" />
      <meta name="description" content="That Sirenlog page does not exist." />
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="mt-2 text-sm">
        That address is not part of Sirenlog. The lab data is still on the overview.
      </p>
      <a className="hit mt-4 inline-flex items-center text-accent underline" href="/">
        Back to overview
      </a>
    </section>
  );
}
