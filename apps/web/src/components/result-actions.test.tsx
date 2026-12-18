import { describe, expect, it } from "vitest";
import { ReportGate } from "./report-gate";
import { ResultActions } from "./result-actions";
import { ShareButton } from "./share-button";

const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";

/** Every element type in a React element tree. */
function types(node: unknown): unknown[] {
  if (Array.isArray(node)) return node.flatMap(types);
  if (node && typeof node === "object" && "props" in node) {
    const el = node as { type: unknown; props: { children?: unknown } };
    return [el.type, ...types(el.props.children)];
  }
  return [];
}

describe("F-1 (DA-checker-ui-r2-1): result actions", () => {
  it("SHARE_LINKS=disabled: the share button is not rendered", () => {
    const t = types(ResultActions({ checkId: CHECK, shareEnabled: false, emailEnabled: true }));
    expect(t).not.toContain(ShareButton);
    expect(t).toContain(ReportGate);
  });

  it("SHARE_LINKS=enabled: the share button is rendered", () => {
    const t = types(ResultActions({ checkId: CHECK, shareEnabled: true, emailEnabled: false }));
    expect(t).toContain(ShareButton);
    expect(t).not.toContain(ReportGate);
  });

  it("nothing enabled: no action block at all", () => {
    expect(ResultActions({ checkId: CHECK, shareEnabled: false, emailEnabled: false })).toBeNull();
  });
});
