// Intentional vulnerable demo file for testing `ai-code-audit-lite`
import cors from "cors";
import jwt from "jsonwebtoken";
import { exec } from "node:child_process";

const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-do-not-use";

export function configureApp(app) {
  app.use(cors({ origin: "*", credentials: true }));
}

export function getUserFromHeader(authHeader) {
  const token = authHeader.replace("Bearer ", "");
  return jwt.decode(token);
}

export function createResetCode() {
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

export async function findByEmail(prisma, email) {
  return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`);
}

export function exportPdf(filename) {
  return exec(`wkhtmltopdf ${filename} out.pdf`);
}

export function verifyWebhook(signature, expected) {
  if (signature !== expected) {
    throw new Error("Invalid signature");
  }
}

export function swallowAuth(fn) {
  try {
    fn();
  } catch (e) {}
}
