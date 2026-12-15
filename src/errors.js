/** An error that means "the tool could not do its job" (exit code 2). */
export class ToolError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = 'ToolError';
    this.code = code;
  }
}
