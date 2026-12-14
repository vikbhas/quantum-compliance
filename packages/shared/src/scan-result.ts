import { z } from "zod";
import { FindingSchema } from "./finding";
import { GradeSchema } from "./grade";

export const ScanKindSchema = z.enum(["tls-public", "tls-deep", "repo"]);
export type ScanKind = z.infer<typeof ScanKindSchema>;

export const ScanStatusSchema = z.enum(["queued", "running", "completed", "failed"]);
export type ScanStatus = z.infer<typeof ScanStatusSchema>;

export const ScanResultSchema = z.object({
  scanId: z.uuid(),
  kind: ScanKindSchema,
  status: ScanStatusSchema,
  target: z.string().min(1).max(253),
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime().optional(),
  grade: GradeSchema.optional(),
  findings: z.array(FindingSchema).max(10_000),
  /** Machine-readable reason when status is "failed"; never a raw stack trace. */
  error: z.string().max(200).optional(),
});
export type ScanResult = z.infer<typeof ScanResultSchema>;
