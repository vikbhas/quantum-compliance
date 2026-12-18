import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const flags = vi.hoisted(() => ({ share: false, email: false }));
vi.mock("@/server/checker-ui/deps", () => ({ shareLinksEnabled: () => flags.share, emailEnabled: () => flags.email }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: () => {} }) }));

const { default: Home } = await import("./page");

/** The "Do you store my results?" answer as rendered. */
function answer(share: boolean, email: boolean): string {
  Object.assign(flags, { share, email });
  const html = renderToStaticMarkup(Home());
  return /Do you store my results\?<\/dt><dd[^>]*>([^<]*)<\/dd>/.exec(html)![1]!;
}

describe("J-5 (TE-checker-ui-r3-4): the landing FAQ names only the features this deployment offers", () => {
  it("both off (production defaults): only the 24 hours", () => {
    expect(answer(false, false)).toBe("Results are kept for 24 hours.");
  });

  it.each([
    [true, false],
    [false, true],
    [true, true],
  ])("SHARE_LINKS on=%s, mail on=%s: one part per enabled feature", (share, email) => {
    const a = answer(share, email);
    expect(a).toMatch(/^Results are kept for 24 hours\. /);
    expect(/share link/i.test(a)).toBe(share);
    expect(/PDF/.test(a)).toBe(email);
    expect(a).toContain("30 days");
  });
});
