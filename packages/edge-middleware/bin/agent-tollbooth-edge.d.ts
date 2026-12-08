export interface EndpointCheckReport {
  ok: boolean;
  url: string;
  method: string;
  httpStatus: number | null;
  network?: string | null;
  priceAtomic?: string | null;
  payTo?: string | null;
  acceptedRails?: string[];
  checks: Record<string, boolean>;
  issues: string[];
}

export function runEndpointCheck(
  targetUrl: string,
  options?: {
    method?: string;
    fetchImpl?: typeof fetch;
  },
): Promise<EndpointCheckReport>;
