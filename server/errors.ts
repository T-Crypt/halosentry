import type { NextFunction, Request, RequestHandler, Response } from "express";

/** Error with an HTTP status; everything else becomes a generic 500. */
export class AppError extends Error {
  constructor(
    public status: number,
    message: string,
    public code = "error",
  ) {
    super(message);
  }
}

/** Wrap async handlers so rejections reach the error middleware. */
export function ah(
  fn: (req: Request, res: Response, next: NextFunction) => Promise<void>,
): RequestHandler {
  return (req, res, next) => {
    fn(req, res, next).catch(next);
  };
}

/** Final error middleware. Logs server-side, returns a safe JSON body. */
export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction) {
  if (err instanceof AppError) {
    res.status(err.status).json({ error: { code: err.code, message: err.message } });
    return;
  }
  console.error("[halosentry] unhandled:", err);
  res.status(500).json({ error: { code: "internal", message: "Internal server error" } });
}

/** Not-found fallback for unknown API paths. */
export function notFound(req: Request, res: Response) {
  res.status(404).json({ error: { code: "not_found", message: `No route for ${req.method} ${req.path}` } });
}