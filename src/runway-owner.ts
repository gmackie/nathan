import { WorkerEntrypoint } from "cloudflare:workers";
import { checkRunwayOwner, type OwnerBinding, type OwnerEnv, type OwnerRequest } from "./auth/runway-owner";

// Also the entire isolated Worker module. No default export, HTTP or other RPC methods.
export class NathanRunwayOwner extends WorkerEntrypoint<OwnerEnv, OwnerBinding> {
  async checkRunwayOwner(input: OwnerRequest) {
    return checkRunwayOwner(this.env, this.ctx.props, arguments.length === 1 ? input : null);
  }
}
