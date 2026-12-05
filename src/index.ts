import type { AuthWorkerEnv } from "./types.js";
import { handleAuthRequest } from "./app.js";

export default {
  async fetch(request: Request, env: AuthWorkerEnv): Promise<Response> {
    return handleAuthRequest(request, env);
  },
};
