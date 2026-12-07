// Minimal REST client for the authenticate endpoint of a journey.
export class JourneyError extends Error {
  constructor(message, { status, transactionId } = {}) {
    super(message);
    this.status = status;
    this.transactionId = transactionId;
  }
}

export class JourneyClient {
  constructor({ host, realm = 'alpha', journey, fetchImpl = fetch }) {
    this.host = host;
    this.journey = journey;
    this.fetch = fetchImpl;
    this.url = `https://${host}/am/json/realms/root/realms/${realm}/authenticate?authIndexType=service&authIndexValue=${encodeURIComponent(journey)}`;
  }

  async post(body, { token } = {}) {
    const headers = { 'Content-Type': 'application/json', 'Accept-API-Version': 'resource=2.1, protocol=1.0', Origin: `https://${this.host}` };
    if (token) headers.Authorization = `Bearer ${token}`;
    const response = await this.fetch(this.url, { method: 'POST', headers, body: JSON.stringify(body) });
    const text = await response.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    const transactionId = response.headers.get('x-forgerock-transactionid') || undefined;
    if (!response.ok) {
      const reason = json && json.message ? json.message : `HTTP ${response.status}`;
      throw new JourneyError(`The journey refused the request: ${reason}`, { status: response.status, transactionId });
    }
    return json;
  }
}

export const findCallback = (step, type, predicate = () => true) => (step.callbacks || []).find((c) => c.type === type && predicate(c));
export const outputValue = (callback, name) => (callback.output.find((o) => o.name === name) || {}).value;
