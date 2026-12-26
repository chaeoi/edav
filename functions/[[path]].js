import { handleRequest } from "./_lib/handler.js";
import setup from "./_lib/setup.generated.js";

export const onRequest = context => handleRequest(context, setup);
