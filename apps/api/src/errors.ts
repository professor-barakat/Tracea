export class HttpError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}
export const notFound = (what: string) => new HttpError(404, 'not_found', `${what} not found`);
export const forbidden = (why = 'not allowed') => new HttpError(403, 'forbidden', why);
export const badRequest = (why: string, details?: unknown) => new HttpError(400, 'bad_request', why, details);
export const conflict = (why: string, details?: unknown) => new HttpError(409, 'conflict', why, details);
