import { ReportGate } from "./report-gate";
import { ShareButton } from "./share-button";

/**
 * Actions under a graded result. F-1: the share button only when SHARE_LINKS=enabled; the PDF
 * gate only when mail is enabled. Both flags come from the server page (validated env).
 */
export function ResultActions({ checkId, shareEnabled, emailEnabled }: { checkId: string; shareEnabled: boolean; emailEnabled: boolean }) {
  if (!shareEnabled && !emailEnabled) return null;
  return (
    <div className="mt-10 space-y-8 border-t border-slate-200 pt-8">
      {shareEnabled && <ShareButton checkId={checkId} />}
      {emailEnabled && <ReportGate checkId={checkId} />}
    </div>
  );
}
