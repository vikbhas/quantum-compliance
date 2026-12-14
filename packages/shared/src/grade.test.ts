import { describe, expect, it } from "vitest";
import { GradeSchema, worseGrade } from "./grade";

describe("Grade", () => {
  it("accepts A-F and rejects anything else", () => {
    expect(GradeSchema.options).toEqual(["A", "B", "C", "D", "E", "F"]);
    expect(GradeSchema.safeParse("G").success).toBe(false);
    expect(GradeSchema.safeParse("a").success).toBe(false);
  });

  it("worseGrade returns the lower grade regardless of order", () => {
    expect(worseGrade("A", "C")).toBe("C");
    expect(worseGrade("F", "B")).toBe("F");
    expect(worseGrade("B", "B")).toBe("B");
  });
});
