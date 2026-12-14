import { createFileRoute, notFound } from "@tanstack/react-router";

export const Route = createFileRoute("/$")({
  head: () => ({
    meta: [
      { title: "Page not found · Sirenlog" },
      { name: "description", content: "That Sirenlog page does not exist." },
      { name: "robots", content: "noindex" },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/404" }],
  }),
  loader: () => {
    throw notFound();
  },
});
