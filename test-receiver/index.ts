// Test-only webhook receiver: logs what the relay forwards so e2e tests can
// read it through `wrangler tail`. Deploy only for testing.
export default {
  async fetch(request: Request): Promise<Response> {
    if (request.method === 'POST') console.log('KLUCHFORMS_TEST_RECEIVED ' + (await request.text()))
    return new Response('ok')
  },
}
