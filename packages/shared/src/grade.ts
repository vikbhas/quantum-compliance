import { z } from "zod";

/** Letter grade for a domain's TLS / quantum readiness. A is best, F is worst. */
export const GradeSchema = z.enum(["A", "B", "C", "D", "E", "F"]);
export type Grade = z.infer<typeof GradeSchema>;

const ORDER: readonly Grade[] = GradeSchema.options;

/** Returns the worse of two grades (used to cap a grade by its weakest factor). */
export function worseGrade(a: Grade, b: Grade): Grade {
  return ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b;
}
