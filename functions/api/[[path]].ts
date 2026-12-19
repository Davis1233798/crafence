import { handleRequest, type WorkerEnv } from "../../src/worker";

export const onRequest = async (context: { request: Request; env: WorkerEnv }): Promise<Response> => {
  return handleRequest(context.request, context.env);
};
