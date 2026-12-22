import { test, expect } from '@playwright/test'
import { Buffer } from 'node:buffer'

async function mockAPI(
  page, signedIn = true, conversationModel = 'test/model', registrationMode = 'open',
  modelAvailability = {
    state: 'verified', checked_at: '2026-10-06T00:19:57Z', inconclusive_models: 0,
    unverified_models: 0, catalog_models: 2, available_models: 2, unavailable_models: 0,
  },
  providerDisclosureAccepted = true,
) {
  let disclosureAccepted = providerDisclosureAccepted
  let chatPreference = {
    default_model_id: null,
    effective_default_model_id: 'test/model',
    service_default_model_id: 'test/model',
    configured_default_available: null,
    default_temperature: null,
    default_max_tokens: null,
    effective_temperature: 0.7,
    effective_max_tokens: 1024,
  }
  let conversation = {
    id: 1, title: 'A useful conversation', model_id: conversationModel, message_count: 2,
    is_pinned: false, archived_at: null,
    created_at: '2026-10-05T12:00:00Z', updated_at: '2026-10-05T12:00:00Z',
    messages: [
      { id: 1, role: 'user', content: 'Explain this code', attachments: [] },
      { id: 2, role: 'assistant', content: '```js\nconst value = 42\n```\n\n' + 'longword'.repeat(70)
        + '\n\n![tracker](https://tracker.invalid/pixel)'
        + '\n\n[blocked script](javascript:window.__markdownExecuted=true)'
        + '\n\n![inline tracker](data:image/svg+xml;base64,PHN2Zy8+)'
        + '\n\n| A | B |\n|---|---|\n| first | second |', attachments: [] },
    ],
  }
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (path === '/api/conversations/' && route.request().method() === 'GET') {
      const view = url.searchParams.get('view') || 'active'
      const visible = view === 'all'
        || (view === 'archived' ? Boolean(conversation.archived_at) : !conversation.archived_at)
      return route.fulfill({ status: 200, json: {
        results: visible ? [conversation] : [],
        counts: {
          active: conversation.archived_at ? 0 : 1,
          archived: conversation.archived_at ? 1 : 0,
        },
        next_cursor: null,
      } })
    }
    if (path === '/api/conversations/' && route.request().method() === 'POST') {
      const payload = route.request().postDataJSON()
      conversation = {
        id: 2, title: payload.title || 'New Chat', model_id: payload.model_id,
        message_count: 0, messages: [], is_pinned: false, archived_at: null,
        temperature: chatPreference.effective_temperature,
        max_tokens: chatPreference.effective_max_tokens,
        system_prompt: '',
        created_at: '2026-10-05T12:02:00Z', updated_at: '2026-10-05T12:02:00Z',
      }
      return route.fulfill({ status: 201, json: conversation })
    }
    if (path === '/api/conversations/1/' && route.request().method() === 'PATCH') {
      const patch = route.request().postDataJSON()
      const next = { ...conversation, ...patch, updated_at: '2026-10-05T12:01:00Z' }
      if (Object.hasOwn(patch, 'archived')) {
        next.archived_at = patch.archived ? '2026-10-05T12:01:00Z' : null
        if (patch.archived) next.is_pinned = false
        delete next.archived
      }
      conversation = next
      return route.fulfill({ status: 200, json: conversation })
    }
    if (path === '/api/attachments/upload/' && route.request().method() === 'POST') {
      return route.fulfill({ status: 201, json: {
        id: 900, kind: 'image', original_name: 'diagram.png', mime_type: 'image/png',
        size: 68, url: '/api/attachments/900/download/', has_text: false, deletable: true,
        deduplicated: false,
      } })
    }
    if (/^\/api\/attachments\/upload\/[0-9a-f-]{36}\/$/.test(path)
        && route.request().method() === 'DELETE') {
      return route.fulfill({ status: 204, body: '' })
    }
    if (/^\/api\/attachments\/(900|910)\/$/.test(path) && route.request().method() === 'DELETE') {
      return route.fulfill({ status: 204, body: '' })
    }
    if (path === '/api/provider-disclosure/' && route.request().method() === 'POST') {
      disclosureAccepted = true
      const { version } = route.request().postDataJSON()
      return route.fulfill({ status: 200, json: { provider_disclosure: {
        required_version: version, accepted: true, accepted_at: '2026-10-15T01:00:00Z',
      } } })
    }
    if (path === '/api/account/preferences/' && route.request().method() === 'PATCH') {
      const patch = route.request().postDataJSON()
      const modelId = Object.hasOwn(patch, 'default_model_id')
        ? patch.default_model_id
        : chatPreference.default_model_id
      const temperature = Object.hasOwn(patch, 'default_temperature')
        ? patch.default_temperature
        : chatPreference.default_temperature
      const maxTokens = Object.hasOwn(patch, 'default_max_tokens')
        ? patch.default_max_tokens
        : chatPreference.default_max_tokens
      chatPreference = {
        default_model_id: modelId,
        effective_default_model_id: modelId || 'test/model',
        service_default_model_id: 'test/model',
        configured_default_available: modelId ? true : null,
        default_temperature: temperature,
        default_max_tokens: maxTokens,
        effective_temperature: temperature ?? 0.7,
        effective_max_tokens: maxTokens ?? 1024,
      }
      return route.fulfill({ status: 200, json: chatPreference })
    }
    const data = {
      '/api/auth/me/': {
        username: signedIn ? 'alice' : null,
        registration_mode: registrationMode,
        ...(signedIn ? { provider_disclosure: {
          required_version: 2,
          accepted: disclosureAccepted,
          accepted_at: disclosureAccepted ? '2026-10-05T10:00:00Z' : null,
        } } : {}),
      },
      '/api/models/': {
        models: [
          {
            id: 'test/model', name: 'Test Vision', vendor: 'Test', vision: true,
            purpose: 'assistant', recommended: true, context: 128000,
            description: 'A capable test model with image input.',
            best_for: 'Image and document analysis',
            performance: {
              probe_latency_ms: 2400, latency_band: 'moderate', sample: 'synthetic_1_token',
            },
            capabilities: {
              input_modalities: ['text', 'document', 'image'],
              attachment_extensions: ['pdf', 'txt', 'md', 'docx', 'jpg', 'jpeg', 'png'],
              document_extensions: ['pdf', 'txt', 'md', 'docx'], documents_as_text: true,
              image_mime_types: ['image/jpeg', 'image/png'], max_images: 1,
              max_image_bytes: null,
            },
            generation: {
              temperature: { min: 0, max: 1, step: 0.1, default: 0.7 },
              max_tokens: { min: 64, max: 4096, step: 64, default: 1024 },
            },
          },
          {
            id: 'text/model', name: 'Text Only', vendor: 'Test', vision: false,
            purpose: 'assistant', recommended: true, context: 32000,
            description: 'A fast text-only test model.',
            best_for: 'General chat and document analysis',
            performance: {
              probe_latency_ms: 900, latency_band: 'fast', sample: 'synthetic_1_token',
            },
            capabilities: {
              input_modalities: ['text', 'document'],
              attachment_extensions: ['pdf', 'txt', 'md', 'docx'],
              document_extensions: ['pdf', 'txt', 'md', 'docx'], documents_as_text: true,
              image_mime_types: [], max_images: 0, max_image_bytes: null,
            },
            generation: {
              temperature: { min: 0, max: 1, step: 0.1, default: 0.7 },
              max_tokens: { min: 64, max: 8192, step: 64, default: 1024 },
            },
          },
        ],
        default: 'test/model',
        availability_checked_at: '2026-10-06T00:19:57Z',
        availability: modelAvailability,
        attachment_limits: {
          max_files_per_message: 8, max_file_bytes: 10485760,
          max_bytes_per_message: 20971520,
        },
      },
      '/api/conversations/1/': conversation,
      '/api/images/models/': { models: [], default: '' },
      '/api/attachments/': [],
      '/api/attachments/910/preview/': {
        text: 'Safe text <script>window.__previewExecuted = true</script>',
        characters: 58,
        truncated: false,
      },
      '/api/account/usage/': {
        storage_bytes: 5242880, storage_limit_bytes: 104857600, attachments: 0,
        attachment_limit: 1000,
        conversations: 1, conversation_limit: 500, messages: 2, message_limit: 10000,
        message_limit_per_conversation: 2000,
        ai_today: {
          date: '2026-10-05', chat_requests: 4, chat_limit: 100, image_requests: 1, image_limit: 10,
          prompt_characters: 420, resets_at: '2026-10-06T00:00:00Z', enabled: true,
        },
      },
      '/api/account/preferences/': chatPreference,
      '/api/account/chat-retention/': {
        archived_days: 0,
        choices: [
          { days: 0, label: 'Keep until I delete' },
          { days: 30, label: 'Delete after 30 days' },
          { days: 90, label: 'Delete after 90 days' },
          { days: 180, label: 'Delete after 180 days' },
          { days: 365, label: 'Delete after 365 days' },
        ],
        scope: 'archived_inactive_conversations',
      },
      '/api/account/deletion/': {
        scheduled: false, requested_at: null, execute_after: null, grace_days: 7,
      },
      '/api/auth/2fa/status/': { enabled: false, recovery_codes_remaining: 0 },
      '/api/auth/sessions/': [{ id: 'opaque-handle', current: true, ua: 'Browser', ip: '198.51.100.1', expires_at: '2026-11-01T00:00:00Z' }],
    }[path]
    return route.fulfill({ status: data ? 200 : 404, json: data || { error: 'Unexpected mock request' } })
  })
}

test('application shell contains no cross-origin scripts', async ({ page }) => {
  await mockAPI(page)
  await page.goto('/')
  await expect(page.locator('script[src^="http://"], script[src^="https://"]')).toHaveCount(0)
})

test('public privacy center is responsive and performs no API bootstrap', async ({ page }) => {
  const apiRequests = []
  page.on('request', (request) => {
    if (new URL(request.url()).pathname.startsWith('/api/')) apiRequests.push(request.url())
  })

  for (const width of [320, 1440]) {
    await page.setViewportSize({ width, height: 844 })
    await page.goto('/privacy/')
    await expect(page).toHaveTitle('Privacy & data · AI Chat Hub')
    await expect(page.getByRole('heading', { name: 'Know where your data goes.' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Important governance gaps' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Retention in the application' })).toBeVisible()
    await expect(page.getByRole('rowheader', { name: 'Account email abuse counters' })).toBeVisible()
    await expect(page.getByText(/Effective 21 December 2026/)).toBeVisible()
    await expect(page.getByRole('rowheader', { name: 'Model comparison feedback' })).toBeVisible()
    await expect(page.getByText('90 days; global aggregate usage is retained 400 days.')).toBeVisible()
    await expect(page.getByText(/No dedicated privacy contact is currently published/)).toBeVisible()
    await expect(page.getByRole('link', { name: 'GitHub security advisory form' })).toHaveAttribute(
      'href', 'https://github.com/Alexandru2984/nvidia_api/security/advisories/new',
    )
    await expect(page.locator('[href^="javascript:"], [href^="data:"]')).toHaveCount(0)
    await expectNoPageOverflow(page)
    await page.screenshot({ path: `test-results/privacy-${width}.png` })
  }

  expect(apiRequests).toEqual([])
})

test('private file library rejects fabricated attachment URLs', async ({ page }) => {
  await mockAPI(page)
  await page.route('**/api/attachments/**', (route) => {
    const url = new URL(route.request().url())
    if (url.pathname !== '/api/attachments/' || route.request().method() !== 'GET') {
      return route.fallback()
    }
    return route.fulfill({ status: 200, json: {
      results: [
        {
          id: 701, kind: 'document', original_name: 'safe.txt', mime_type: 'text/plain',
          size: 12, url: '/api/attachments/701/download/', has_text: true, deletable: false,
        },
        {
          id: 702, kind: 'document', original_name: 'cross-origin.txt', mime_type: 'text/plain',
          size: 12, url: 'https://attacker.invalid/private', has_text: true, deletable: false,
        },
        {
          id: 703, kind: 'document', original_name: 'script.txt', mime_type: 'text/plain',
          size: 12, url: 'javascript:window.__attachmentExecuted=true', has_text: true, deletable: false,
        },
        {
          id: 704, kind: 'document', original_name: 'query.txt', mime_type: 'text/plain',
          size: 12, url: '/api/attachments/704/download/?next=https://attacker.invalid',
          has_text: true, deletable: false,
        },
      ],
      next_cursor: null,
    } })
  })

  await page.goto('/')
  await page.getByTitle('Settings', { exact: true }).click()
  await expect(page.getByRole('link', { name: 'safe.txt' })).toHaveAttribute(
    'href', '/api/attachments/701/download/',
  )
  for (const name of ['cross-origin.txt', 'script.txt', 'query.txt']) {
    await expect(page.getByText(name, { exact: true })).toBeVisible()
    await expect(page.getByRole('link', { name })).toHaveCount(0)
  }
  await expect(page.getByText('File link unavailable', { exact: false })).toHaveCount(3)
  await expect(page.locator('[href^="javascript:"], [href*="attacker.invalid"]')).toHaveCount(0)
  expect(await page.evaluate(() => window.__attachmentExecuted)).toBeUndefined()
})

test('message attachments never load cross-origin URLs from API data', async ({ page }) => {
  await mockAPI(page)
  const crossOriginRequests = []
  page.on('request', (request) => {
    if (request.url().includes('attacker.invalid')) crossOriginRequests.push(request.url())
  })
  await page.route(/\/api\/conversations\/1\/(?:\?.*)?$/, (route) => route.fulfill({ status: 200, json: {
    id: 1, title: 'A useful conversation', model_id: 'test/model', message_count: 1,
    is_pinned: false, archived_at: null,
    created_at: '2026-10-05T12:00:00Z', updated_at: '2026-10-05T12:00:00Z',
    messages: [{
      id: 1, role: 'user', content: 'untrusted attachment response',
      attachments: [{
        id: 705, kind: 'image', original_name: 'remote.png', mime_type: 'image/png',
        size: 68, url: 'https://attacker.invalid/pixel', has_text: false, deletable: false,
      }],
    }],
  } }))

  await page.goto('/')
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await expect(page.getByText('File link unavailable', { exact: true })).toBeVisible()
  await expect(page.locator('img[src*="attacker.invalid"], a[href*="attacker.invalid"]')).toHaveCount(0)
  expect(crossOriginRequests).toEqual([])
})

test('chat stream accepts CRLF SSE framing', async ({ page }) => {
  await mockAPI(page)
  await page.route('**/api/conversations/1/messages/', (route) => {
    const final = {
      done: true,
      user_message: {
        id: 3, role: 'user', content: 'test CRLF', attachments: [],
        created_at: '2026-11-14T00:00:00Z',
      },
      assistant_message: {
        id: 4, role: 'assistant', content: 'CRLF stream completed', attachments: [],
        created_at: '2026-11-14T00:00:01Z',
      },
      conversation: {
        id: 1, title: 'A useful conversation', model_id: 'test/model', message_count: 4,
        is_pinned: false, archived_at: null,
        created_at: '2026-10-05T12:00:00Z', updated_at: '2026-11-14T00:00:01Z',
      },
    }
    return route.fulfill({
      status: 200,
      contentType: 'text/event-stream',
      body: `data: {"chunk":"CRLF partial"}\r\n\r\ndata: ${JSON.stringify(final)}\r\n\r\n`,
    })
  })

  await page.goto('/')
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('test CRLF')
  await page.getByTitle('Send').click()

  await expect(page.getByText('CRLF stream completed')).toBeVisible()
  await expect(page.getByText('CRLF partial')).toHaveCount(0)
})

test('incomplete chat stream fails closed and clears optimistic messages', async ({ page }) => {
  await mockAPI(page)
  await page.route('**/api/conversations/1/messages/', (route) => route.fulfill({
    status: 200,
    contentType: 'text/event-stream',
    body: 'data: {"chunk":"uncommitted partial reply"}\n\n',
  }))

  await page.goto('/')
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('test incomplete')
  await page.getByTitle('Send').click()

  await expect(page.getByText('The response stream ended unexpectedly. Try again.')).toBeVisible()
  await expect(page.getByText('uncommitted partial reply')).toHaveCount(0)
})

test('oversized chat stream fails closed without rendering payload', async ({ page }) => {
  await mockAPI(page)
  const oversized = 'x'.repeat(3 * 1024 * 1024)
  await page.route('**/api/conversations/1/messages/', (route) => route.fulfill({
    status: 200,
    contentType: 'text/event-stream',
    body: `data: {"chunk":"${oversized}"}\n\n`,
  }))

  await page.goto('/')
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('test oversized')
  await page.getByTitle('Send').click()

  await expect(page.getByText('The response stream was invalid. Try again later.')).toBeVisible()
  await expect(page.locator('.assistant-bubble', { hasText: 'xxxxx' })).toHaveCount(0)
})

test('provider disclosure gates the first request and remains usable on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page, true, 'test/model', 'open', undefined, false)
  let providerRequests = 0
  await page.route('**/api/conversations/1/messages/', (route) => {
    providerRequests += 1
    const userMessage = {
      id: 3, role: 'user', content: 'private prompt', attachments: [],
      created_at: '2026-10-15T01:00:01Z',
    }
    const assistantMessage = {
      id: 4, role: 'assistant', content: 'safe response', attachments: [],
      created_at: '2026-10-15T01:00:02Z',
    }
    return route.fulfill({
      status: 200,
      contentType: 'text/event-stream',
      body: `data: ${JSON.stringify({
        done: true,
        user_message: userMessage,
        assistant_message: assistantMessage,
        conversation: {
          id: 1, title: 'A useful conversation', model_id: 'test/model',
          message_count: 4, is_pinned: false, archived_at: null,
          created_at: '2026-10-05T12:00:00Z', updated_at: '2026-10-15T01:00:02Z',
        },
      })}\n\n`,
    })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('private prompt')
  const send = page.getByTitle('Send')
  await send.click()

  const dialog = page.getByRole('dialog', { name: 'Before your first AI request' })
  await expect(dialog).toBeVisible()
  await expect(dialog).toContainText('Only documents and images marked as included')
  await expect(dialog).toContainText('Model comparison sends the prompt to both selected NVIDIA models')
  await expect(dialog.getByRole('link', { name: 'privacy policy' })).toHaveAttribute(
    'href', 'https://www.nvidia.com/en-us/about-nvidia/privacy-policy/',
  )
  await expect(dialog.getByRole('link', { name: 'complete privacy notice' })).toHaveAttribute(
    'href', '/privacy/',
  )
  expect(providerRequests).toBe(0)
  await expectNoPageOverflow(page)
  await page.screenshot({ path: 'test-results/provider-disclosure-320.png' })

  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(send).toBeFocused()
  await send.click()
  await dialog.getByRole('button', { name: 'I understand — continue' }).click()

  await expect(dialog).toHaveCount(0)
  await expect.poll(() => providerRequests).toBe(1)
  await expect(page.getByText('safe response')).toBeVisible()
  await expectNoPageOverflow(page)
})

test('stale disclosure text cannot accept a newer server version', async ({ page }) => {
  await mockAPI(page)
  let providerRequests = 0
  await page.route('**/api/conversations/1/messages/', (route) => {
    providerRequests += 1
    if (providerRequests === 1) {
      return route.fulfill({
        status: 428,
        json: {
          error: 'Review how your content is sent to NVIDIA before generating.',
          code: 'provider_disclosure_required',
          provider_disclosure: {
            required_version: 3, accepted: false, accepted_at: null,
          },
        },
      })
    }
    return route.abort()
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'A useful conversation', exact: false }).first().click()
  const composer = page.getByRole('textbox', { name: 'Message', exact: true })
  await composer.fill('preserve this draft')
  await page.getByTitle('Send').click()

  const dialog = page.getByRole('dialog', { name: 'Before your first AI request' })
  await expect(dialog).toBeVisible()
  await expect(composer).toHaveValue('preserve this draft')
  await expect(dialog).toContainText(
    'This disclosure has changed. Reload the page to review its current text',
  )
  await expect(dialog.getByRole('button', { name: 'Reload to review' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'I understand — continue' })).toHaveCount(0)
  expect(providerRequests).toBe(1)
})

test('conversation settings enforce the selected model generation contract', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByTitle(/Conversation settings/).click()

  const panel = page.locator('.convo-settings')
  await expect(panel.locator('input[type="range"]')).toHaveAttribute('max', '1')
  await expect(panel.locator('input[type="number"]')).toHaveAttribute('max', '4096')
  await expect(panel).toContainText('up to 4,096 output tokens')
  await expectNoPageOverflow(page)
})

test('reasoning models expose only their supported generation controls on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  const generation = {
    temperature: { min: 0, max: 1, step: 0.1, default: 0.7 },
    max_tokens: { min: 64, max: 4096, step: 64, default: 1024 },
  }
  await page.route('**/api/models/', (route) => route.fulfill({ json: {
    models: [
      {
        id: 'test/model', name: 'Effort Model', vendor: 'Test', purpose: 'reasoning',
        generation: {
          ...generation,
          top_p: { min: 0.05, max: 1, step: 0.05, default: 1 },
          reasoning: { mode: 'effort', efforts: ['low', 'high'], default: null },
        },
      },
      {
        id: 'text/model', name: 'Toggle Model', vendor: 'Test', purpose: 'reasoning',
        generation: { ...generation, reasoning: { mode: 'toggle', default: null } },
      },
      {
        id: 'basic/model', name: 'Basic Model', vendor: 'Test', purpose: 'assistant',
        generation,
      },
    ],
    default: 'test/model',
    availability: {
      state: 'verified', catalog_models: 3, available_models: 3, unavailable_models: 0,
    },
  } }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  const modelSelect = page.getByLabel('Chat model')
  await expect(modelSelect.locator('optgroup[label="Reasoning"] option')).toHaveCount(2)
  const panel = page.locator('.convo-settings')
  const settings = page.getByTitle(/Conversation settings/)
  await settings.click()
  await panel.getByLabel('Top-p').fill('0.8')
  await expect(panel.getByLabel('Reasoning effort').locator('option')).toHaveCount(3)
  await panel.getByLabel('Reasoning effort').selectOption('high')
  let saved = page.waitForRequest((request) =>
    request.method() === 'PATCH' && new URL(request.url()).pathname === '/api/conversations/1/')
  await panel.getByRole('button', { name: 'Save' }).click()
  expect((await saved).postDataJSON()).toMatchObject({ top_p: 0.8, reasoning_effort: 'high' })
  await expect(panel).toHaveCount(0)
  await settings.click()
  await expect(panel.getByLabel('Top-p')).toHaveValue('0.8')
  await expect(panel.getByLabel('Reasoning effort')).toHaveValue('high')
  await expectNoPageOverflow(page)
  await panel.getByLabel('Top-p').fill('')
  await panel.getByLabel('Reasoning effort').selectOption('')
  saved = page.waitForRequest((request) =>
    request.method() === 'PATCH' && new URL(request.url()).pathname === '/api/conversations/1/')
  await panel.getByRole('button', { name: 'Save' }).click()
  expect((await saved).postDataJSON()).toMatchObject({ top_p: null, reasoning_effort: '' })
  await expect(panel).toHaveCount(0)

  await modelSelect.selectOption('text/model')
  await expect(modelSelect).toHaveValue('text/model')
  await settings.click()
  await expect(panel.getByLabel('Top-p')).toHaveCount(0)
  await panel.getByRole('combobox', { name: 'Reasoning', exact: true }).selectOption('false')
  saved = page.waitForRequest((request) =>
    request.method() === 'PATCH' && new URL(request.url()).pathname === '/api/conversations/1/')
  await panel.getByRole('button', { name: 'Save' }).click()
  expect((await saved).postDataJSON()).toMatchObject({ reasoning_enabled: false })
  await expect(panel).toHaveCount(0)

  await modelSelect.selectOption('basic/model')
  await expect(modelSelect).toHaveValue('basic/model')
  await settings.click()
  await expect(panel.getByRole('combobox', { name: 'Reasoning', exact: true })).toHaveCount(0)
  await expect(panel.getByLabel('Reasoning effort')).toHaveCount(0)
  await expect(panel.getByLabel('Top-p')).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('provider reasoning streams separately from the answer and survives completion', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.addInitScript(() => {
    const fetch = window.fetch
    window.fetch = (path, options) => {
      if (['/api/conversations/1/messages/', '/api/messages/4/regenerate/'].includes(path)
          && options?.method === 'POST') {
        const stream = new ReadableStream({
          start(controller) {
            window.sendChatEvent = (event) => {
              controller.enqueue(new TextEncoder().encode(`data: ${JSON.stringify(event)}\n\n`))
              if (event.done) controller.close()
            }
          },
        })
        return Promise.resolve(new Response(stream, {
          headers: { 'Content-Type': 'text/event-stream' },
        }))
      }
      return fetch(path, options)
    }
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('Explain the result')
  await page.getByTitle('Send').click()
  await page.waitForFunction(() => typeof window.sendChatEvent === 'function')
  const userMessage = { id: 3, role: 'user', content: 'Explain the result', attachments: [] }
  await page.evaluate((message) => {
    window.sendChatEvent({ user_message: message })
    window.sendChatEvent({ reasoning_chunk: 'Consider ' })
    window.sendChatEvent({ reasoning_chunk: '<b>the input</b>' })
  }, userMessage)
  const reasoning = page.locator('.provider-reasoning')
  await expect(reasoning.locator('summary')).toHaveText('Provider reasoning · generating')
  await reasoning.locator('summary').click()
  await expect(reasoning.locator('.reasoning-text')).toHaveText('Consider <b>the input</b>')
  await expect(reasoning.locator('b')).toHaveCount(0)
  await page.evaluate(() => window.sendChatEvent({ chunk: 'The result is 42.' }))
  await expect(page.getByText('The result is 42.')).toBeVisible()
  await page.evaluate((message) => window.sendChatEvent({
    done: true,
    user_message: message,
    assistant_message: {
      id: 4, role: 'assistant', content: 'The result is 42.', attachments: [],
      model_id: 'text/model', reasoning_content: 'Consider <b>the input</b>',
    },
    conversation: { id: 1, title: 'A useful conversation', model_id: 'test/model', message_count: 4 },
  }), userMessage)
  await expect(reasoning.locator('summary')).toHaveText('Provider reasoning')
  await reasoning.locator('summary').click()
  await expect(reasoning.locator('.reasoning-text')).toHaveText('Consider <b>the input</b>')
  await expect(page.getByText('Explain the result', { exact: true })).toHaveCount(1)
  await expect(reasoning.locator('..').getByText('Text Only · Test')).toBeVisible()
  await expectNoPageOverflow(page)

  const replacement = {
    id: 5, role: 'assistant', model_id: 'test/model', content: 'A new result.',
    reasoning_content: 'A second explanation.', attachments: [],
  }
  const conversation = {
    id: 1, title: 'A useful conversation', model_id: 'test/model', message_count: 4,
  }
  await page.route((url) => url.pathname === '/api/conversations/1/', (route) =>
    route.fulfill({ json: {
      ...conversation,
      messages: [
        { id: 1, role: 'user', content: 'Explain this code', attachments: [] },
        { id: 2, role: 'assistant', content: 'Previous answer', attachments: [] },
        userMessage, replacement,
      ],
    } }))
  await page.evaluate(() => { delete window.sendChatEvent })
  await reasoning.locator('..').getByTitle('Regenerate from this message').click()
  await page.waitForFunction(() => typeof window.sendChatEvent === 'function')
  await page.evaluate(() => window.sendChatEvent({ reasoning_chunk: 'A second ' }))
  await expect(reasoning.locator('summary')).toHaveText('Provider reasoning · generating')
  await reasoning.locator('summary').click()
  await expect(reasoning.locator('.reasoning-text')).toHaveText('A second')
  await page.evaluate((event) => window.sendChatEvent(event), {
    done: true, assistant_message: replacement, conversation,
  })
  await expect(reasoning.locator('summary')).toHaveText('Provider reasoning')
  await expect(page.getByText('A new result.')).toBeVisible()
  await reasoning.locator('summary').click()
  await expect(reasoning.locator('.reasoning-text')).toHaveText('A second explanation.')
  await expect(reasoning.locator('..').getByText('Test Vision · Test')).toBeVisible()
  await expectNoPageOverflow(page)
})

test('malformed provider reasoning clears the optimistic chat stream', async ({ page }) => {
  await mockAPI(page)
  await page.route('**/api/conversations/1/messages/', (route) => route.fulfill({
    contentType: 'text/event-stream',
    body: 'data: {"reasoning_chunk":"Partial reasoning"}\n\ndata: {"reasoning_chunk":123}\n\n',
  }))
  await page.goto('/')
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('Malformed reasoning test')
  await page.getByTitle('Send').click()
  await expect(page.getByText('The response stream was invalid. Try again later.')).toBeVisible()
  await expect(page.locator('.provider-reasoning')).toHaveCount(0)
  await expect(page.getByText('Malformed reasoning test', { exact: true })).toHaveCount(0)
})

test('branching from a message opens a separate conversation and preserves the source', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  const branch = {
    id: 9, title: 'A useful conversation (Branch)', model_id: 'test/model',
    message_count: 1, branched_from: 1, omitted_attachments: 1,
    messages: [{ id: 12, role: 'user', content: 'Explain this code', attachments: [] }],
  }
  await page.route('**/api/conversations/1/branch/', (route) => {
    expect(route.request().postDataJSON()).toEqual({ up_to_message_id: 1, model_id: 'test/model' })
    return route.fulfill({ status: 201, json: branch })
  })
  await page.route('**/api/conversations/9/**', (route) => route.fulfill({ json: branch }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  page.once('dialog', async (dialog) => {
    expect(dialog.message()).toContain('Files are omitted')
    await dialog.accept()
  })
  await page.locator('.msg.user').getByRole('button', { name: 'Branch', exact: true }).click()
  await expect(page.locator('.title')).toHaveText(branch.title)
  await expect(page.locator('.msg')).toHaveCount(1)
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await expect(page.getByRole('status')).toContainText('1 attachment')
  await page.getByRole('button', { name: /A useful conversation.*2 msg/ }).click()
  await expect(page.locator('.msg')).toHaveCount(2)
  await expectNoPageOverflow(page)
})

test('2FA enrollment sends and then clears the current password', async ({ page }) => {
  await mockAPI(page)
  const payloads = []
  await page.route('**/api/auth/2fa/enroll/', async (route) => {
    payloads.push(route.request().postDataJSON())
    if (payloads.length === 1) {
      await route.fulfill({ status: 401, json: { error: 'Wrong password.' } })
      return
    }
    await route.fulfill({ status: 200, json: {
      secret: 'JBSWY3DPEHPK3PXP',
      provisioning_uri: 'otpauth://totp/test',
      qr_data_url: 'data:image/svg+xml;base64,PHN2Zy8+',
    } })
  })
  await page.goto('/')
  await page.getByTitle('Settings', { exact: true }).click()
  const panel = page.getByRole('heading', { name: 'Two-factor authentication' }).locator('..')
  const password = panel.getByLabel('Current password', { exact: true })

  await password.fill('first-password')
  await panel.getByRole('button', { name: 'Enable 2FA' }).click()
  await expect(panel.getByText('Wrong password.')).toBeVisible()
  await expect(password).toHaveValue('')

  await password.fill('second-password')
  await panel.getByRole('button', { name: 'Enable 2FA' }).click()
  await expect(panel.getByAltText('2FA QR')).toBeVisible()
  expect(payloads).toEqual([
    { password: 'first-password' },
    { password: 'second-password' },
  ])
  await panel.getByRole('button', { name: 'Cancel' }).click()
  await expect(panel.getByLabel('Current password', { exact: true })).toHaveValue('')
})

test('expired session controls reauthenticate with 2FA and resume revocation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  let otherActive = true
  let recentlyAuthenticated = false
  const reauthPayloads = []
  await page.route('**/api/auth/sessions/**', async (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/api/auth/sessions/' && route.request().method() === 'GET') {
      const sessions = [{
        id: 'current-handle', current: true, ua: 'This browser', ip: '198.51.100.1',
        login_at: '2026-10-14T10:00:00Z', expires_at: '2026-11-01T00:00:00Z',
      }]
      if (otherActive) sessions.push({
        id: 'other-handle', current: false, ua: 'Unknown browser', ip: '203.0.113.9',
        login_at: '2026-10-13T10:00:00Z', expires_at: '2026-11-01T00:00:00Z',
      })
      return route.fulfill({ status: 200, json: sessions })
    }
    if (url.pathname === '/api/auth/sessions/other-handle/'
        && route.request().method() === 'DELETE') {
      if (!recentlyAuthenticated) return route.fulfill({ status: 403, json: {
        error: 'Confirm your identity to continue.',
        reauthentication_required: true,
        two_factor_required: true,
      } })
      otherActive = false
      return route.fulfill({ status: 204, body: '' })
    }
    return route.fallback()
  })
  await page.route('**/api/auth/reauthenticate/', async (route) => {
    reauthPayloads.push(route.request().postDataJSON())
    recentlyAuthenticated = true
    return route.fulfill({ status: 200, json: { authenticated: true, valid_for_seconds: 300 } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()
  const panel = page.getByRole('heading', { name: 'Active sessions' }).locator('..')
  page.once('dialog', (dialog) => dialog.accept())
  await panel.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(panel.getByText('this action needs a recent sign-in confirmation')).toBeVisible()
  await panel.getByLabel('Current password').fill('correct-password')
  await panel.getByLabel('2FA or recovery code').fill('123456')
  await panel.getByRole('button', { name: 'Confirm and continue' }).click()

  await expect(panel.getByText('Unknown browser')).toHaveCount(0)
  expect(reauthPayloads).toEqual([{ password: 'correct-password', code: '123456' }])
  await expectNoPageOverflow(page)
})

test('account export reauthenticates and starts a download without mobile overflow', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await page.addInitScript(() => {
    HTMLAnchorElement.prototype.click = function click() {
      window.__accountExportDownload = { href: this.href, download: this.download }
    }
  })
  await mockAPI(page)
  const reauthPayloads = []
  await page.route('**/api/auth/reauthenticate/', async (route) => {
    reauthPayloads.push(route.request().postDataJSON())
    await route.fulfill({ status: 200, json: { authenticated: true, valid_for_seconds: 300 } })
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()
  const panel = page.getByRole('heading', { name: 'Export your data' }).locator('..')
  await panel.getByRole('button', { name: 'Prepare account export…' }).click()
  await panel.getByLabel('Current password').fill('correct-password')
  await panel.getByRole('button', { name: 'Verify and download' }).click()

  expect(reauthPayloads).toEqual([{ password: 'correct-password' }])
  await expect.poll(
    () => page.evaluate(() => window.__accountExportDownload),
  ).toEqual({
    href: 'http://127.0.0.1:5179/api/account/export/', download: '',
  })
  await expect(panel.getByLabel('Current password')).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('conversation export requires reauthentication and stays usable on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await page.addInitScript(() => {
    HTMLAnchorElement.prototype.click = function click() {
      window.__conversationExportDownload = { href: this.href, download: this.download }
    }
  })
  await mockAPI(page)
  const reauthPayloads = []
  await page.route('**/api/auth/reauthenticate/', async (route) => {
    const payload = route.request().postDataJSON()
    reauthPayloads.push(payload)
    if (!payload.code) {
      return route.fulfill({
        status: 401,
        json: { error: 'Two-factor code required.', two_factor_required: true },
      })
    }
    await route.fulfill({ status: 200, json: { authenticated: true, valid_for_seconds: 300 } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('button', { name: 'Download conversation as Markdown' }).click()

  const dialog = page.getByRole('dialog', { name: 'Export conversation' })
  await expect(dialog).toBeVisible()
  await dialog.getByLabel('Current password').fill('correct-password')
  await dialog.getByRole('button', { name: 'Verify and download' }).click()
  await expect(dialog.getByLabel('2FA or recovery code')).toBeVisible()
  await page.screenshot({ path: 'test-results/conversation-export-320.png' })
  await dialog.getByLabel('2FA or recovery code').fill('aaaa1111-bbbb2222')
  await dialog.getByRole('button', { name: 'Verify and download' }).click()

  expect(reauthPayloads).toEqual([
    { password: 'correct-password' },
    { password: 'correct-password', code: 'aaaa1111-bbbb2222' },
  ])
  await expect.poll(
    () => page.evaluate(() => window.__conversationExportDownload),
  ).toEqual({
    href: 'http://127.0.0.1:5179/api/conversations/1/export/', download: '',
  })
  await expect(dialog).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Download conversation as Markdown' })).toBeFocused()
  await expectNoPageOverflow(page)
})

test('expired admin access requires responsive password and 2FA step-up', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  const payloads = []
  await page.route('**/api/auth/admin-reauthenticate/', async (route) => {
    payloads.push(route.request().postDataJSON())
    await route.fulfill({
      status: 200,
      json: { authenticated: true, valid_for_seconds: 300 },
    })
  })

  await page.goto('/?admin_reauth=1&next=%2Fadmin%2Fchat%2F')
  const dialog = page.getByRole('dialog', { name: 'Confirm admin access' })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByLabel('Current password')).toBeFocused()
  await dialog.getByLabel('Current password').fill('correct-password')
  await dialog.getByLabel('2FA or recovery code').fill('aaaa1111-bbbb2222')
  await page.screenshot({ path: 'test-results/admin-reauth-320.png' })
  await expectNoPageOverflow(page)
  await dialog.getByRole('button', { name: 'Verify and open admin' }).click()

  await expect.poll(() => payloads).toEqual([{
    password: 'correct-password', code: 'aaaa1111-bbbb2222',
  }])
  await page.waitForURL('**/admin/chat/')
  await expect(dialog).toHaveCount(0)
})

test('admin step-up rejects an external return target and can be canceled', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  await page.goto('/?admin_reauth=1&next=https%3A%2F%2Fattacker.invalid%2F')

  const dialog = page.getByRole('dialog', { name: 'Confirm admin access' })
  await expect(dialog).toBeVisible()
  await dialog.getByRole('button', { name: 'Cancel' }).click()

  await expect(dialog).toHaveCount(0)
  await expect.poll(() => page.evaluate(() => window.location.pathname + window.location.search)).toBe('/')
  await expectNoPageOverflow(page)
})

test('scheduled account deletion can be created and canceled on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  let scheduled = false
  const mutations = []
  await page.route('**/api/account/deletion/', async (route) => {
    const method = route.request().method()
    if (method === 'GET') {
      return route.fulfill({ status: 200, json: {
        scheduled, requested_at: scheduled ? '2026-10-18T00:00:00Z' : null,
        execute_after: scheduled ? '2026-10-25T00:00:00Z' : null, grace_days: 7,
      } })
    }
    mutations.push({ method, payload: route.request().postDataJSON() })
    scheduled = method === 'POST'
    return route.fulfill({ status: method === 'POST' ? 201 : 200, json: {
      scheduled, requested_at: scheduled ? '2026-10-18T00:00:00Z' : null,
      execute_after: scheduled ? '2026-10-25T00:00:00Z' : null, grace_days: 7,
    } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()
  const panel = page.getByRole('heading', { name: 'Danger zone' }).locator('..')
  await panel.getByRole('button', { name: 'Schedule deletion…' }).click()
  await panel.getByLabel('Scheduled deletion password').fill('correct-password')
  page.once('dialog', (dialog) => dialog.accept())
  await panel.getByRole('button', { name: 'Schedule account deletion' }).click()
  await expect(panel.getByText(/eligible for permanent deletion after/)).toBeVisible()

  await panel.getByRole('button', { name: 'Cancel scheduled deletion…' }).click()
  await panel.getByLabel('Scheduled deletion password').fill('correct-password')
  await panel.getByRole('button', { name: 'Keep my account' }).click()
  await expect(panel.getByText(/Start a 7-day grace period/)).toBeVisible()
  expect(mutations).toEqual([
    { method: 'POST', payload: { password: 'correct-password' } },
    { method: 'DELETE', payload: { password: 'correct-password' } },
  ])
  await expectNoPageOverflow(page)
})

async function expectNoPageOverflow(page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
}

for (const width of [320, 390, 768, 1440]) {
  test(`chat and settings fit ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 })
    await mockAPI(page)
    await page.goto('/')
    await expect(page.getByRole('textbox', { name: 'Message', exact: true })).toBeVisible()
    if (width <= 760) await page.getByRole('button', { name: 'Open conversations' }).click()
    await page.getByRole('button', { name: /A useful conversation/ }).click()
    await expect(page.getByText('Open image: tracker', { exact: true })).toBeVisible()
    await expect(page.locator('img[src*="tracker.invalid"]')).toHaveCount(0)
    await expect(page.getByText('blocked script', { exact: true })).toBeVisible()
    await expect(page.getByText('blocked script', { exact: true })).not.toHaveAttribute('href')
    await expect(page.getByText('Blocked image: inline tracker', { exact: true })).toBeVisible()
    await expect(page.locator('[href^="javascript:"], [href^="data:"]')).toHaveCount(0)
    expect(await page.evaluate(() => window.__markdownExecuted)).toBeUndefined()
    await expectNoPageOverflow(page)
    await page.screenshot({ path: `test-results/chat-${width}.png` })
    if (width <= 760) await page.getByRole('button', { name: 'Open conversations' }).click()
    await page.getByTitle('Settings', { exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Storage & files' })).toBeVisible()
    await expect(page.getByText('5.0 MB of 100 MB used')).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Saved files', exact: true })).toBeVisible()
    await expect(page.getByLabel('File storage used')).toHaveAttribute('value', '0')
    await expect(page.getByLabel('File storage used')).toHaveAttribute('max', '1000')
    await page.getByRole('heading', { name: 'Saved files', exact: true }).locator('..').screenshot({
      path: `test-results/file-storage-${width}.png`,
    })
    await expect(page.getByRole('heading', { name: 'Saved chat data' })).toBeVisible()
    await expect(page.getByLabel('Conversation storage used')).toHaveAttribute('value', '1')
    await expect(page.getByLabel('Message storage used')).toHaveAttribute('value', '2')
    await expect(page.getByRole('heading', { name: "Today's AI usage" })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Export your data' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Privacy & data' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Open the complete privacy notice' })).toHaveAttribute(
      'href', '/privacy/',
    )
    await expect(page.getByLabel('Daily chat requests used')).toHaveAttribute('value', '4')
    await expect(page.getByLabel('Daily generated images used')).toHaveAttribute('value', '1')
    await page.getByLabel('Color theme').selectOption('light')
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
    await expectNoPageOverflow(page)
    await page.screenshot({ path: `test-results/settings-${width}.png` })
    await page.getByRole('heading', { name: 'Danger zone' }).scrollIntoViewIfNeeded()
    await expect(page.getByRole('heading', { name: 'Danger zone' })).toBeInViewport()
    await expectNoPageOverflow(page)
  })

  test(`sign in fits ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 568 })
    await mockAPI(page, false)
    await page.goto('/')
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Privacy & data' })).toHaveAttribute('href', '/privacy/')
    await expectNoPageOverflow(page)
  })
}

test('default chat model persists and drives the next conversation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()

  const preferenceRequest = page.waitForRequest((request) => (
    new URL(request.url()).pathname === '/api/account/preferences/'
      && request.method() === 'PATCH'
  ))
  await page.getByLabel('Default chat model').selectOption('text/model')
  expect((await preferenceRequest).postDataJSON()).toEqual({ default_model_id: 'text/model' })
  await expect(page.getByLabel('Default chat model')).toHaveValue('text/model')
  await expect(page.getByRole('status')).toContainText(
    'Text Only is now the default for new conversations.',
  )

  await page.getByRole('button', { name: 'Close settings' }).click()
  await page.getByRole('button', { name: 'Open conversations' }).click()
  const createRequest = page.waitForRequest((request) => (
    new URL(request.url()).pathname === '/api/conversations/'
      && request.method() === 'POST'
  ))
  await page.getByRole('button', { name: 'New chat' }).click()
  expect((await createRequest).postDataJSON()).toMatchObject({ model_id: 'text/model' })
  await expect(page.getByLabel('Chat model')).toHaveValue('text/model')
  await expectNoPageOverflow(page)
})

test('generation defaults are persisted and applied to a new conversation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()

  await page.locator('#default-temperature').fill('0.3')
  await page.getByLabel('Maximum output tokens').fill('2048')
  const preferenceRequest = page.waitForRequest((request) => (
    new URL(request.url()).pathname === '/api/account/preferences/'
      && request.method() === 'PATCH'
  ))
  await page.getByRole('button', { name: 'Save generation defaults' }).click()
  expect((await preferenceRequest).postDataJSON()).toEqual({
    default_temperature: 0.3,
    default_max_tokens: 2048,
  })
  await expect(page.getByRole('status')).toContainText(
    'Generation defaults saved: temperature 0.3 and up to 2,048 output tokens.',
  )

  await page.getByRole('button', { name: 'Close settings' }).click()
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: 'New chat' }).click()
  await page.getByTitle('Conversation settings (system prompt, temperature, max tokens)').click()
  await expect(page.locator('.convo-settings input[type="range"]')).toHaveValue('0.3')
  await expect(page.locator('.convo-settings input[type="number"]')).toHaveValue('2048')
  await expectNoPageOverflow(page)
})

test('model explorer can persist a new default without switching the active chat', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('button', { name: 'Open model explorer' }).click()

  const preferenceRequest = page.waitForRequest((request) => (
    new URL(request.url()).pathname === '/api/account/preferences/'
      && request.method() === 'PATCH'
  ))
  await page.getByRole('button', { name: 'Set Text Only as default' }).click()
  expect((await preferenceRequest).postDataJSON()).toEqual({ default_model_id: 'text/model' })
  await expect(page.getByRole('status')).toContainText(
    'Text Only is now the default for new conversations.',
  )
  await expect(page.getByRole('button', { name: 'Text Only is the default model' })).toBeDisabled()
  await expect(page.getByLabel('Chat model')).toHaveValue('test/model')
  await expectNoPageOverflow(page)
  await page.screenshot({ path: 'test-results/model-default-390.png' })
})

test('choosing a model for a new conversation does not rewrite the saved default', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  let preferenceWrites = 0
  page.on('request', (request) => {
    if (request.method() === 'PATCH'
        && new URL(request.url()).pathname === '/api/account/preferences/') {
      preferenceWrites += 1
    }
  })
  await mockAPI(page)
  await page.goto('/')

  await page.getByLabel('Chat model').selectOption('text/model')
  await expect(page.getByLabel('Chat model')).toHaveValue('text/model')
  await page.getByRole('button', { name: 'Open model explorer' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  const defaultCard = dialog.getByRole('button', { name: 'Use Test Vision' }).locator('..')
  const selectedCard = dialog.getByRole('button', { name: 'Use Text Only' }).locator('..')
  await expect(defaultCard.locator('.default-pill')).toHaveText('Default')
  await expect(defaultCard.getByRole('button', { name: 'Test Vision is the default model' })).toBeDisabled()
  await expect(selectedCard.locator('.current-pill')).toHaveText('Current')
  await expect(selectedCard.getByRole('button', { name: 'Set Text Only as default' })).toBeEnabled()
  expect(preferenceWrites).toBe(0)
  await expectNoPageOverflow(page)
})

test('system theme follows the browser while an explicit override stays fixed', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.emulateMedia({ colorScheme: 'light' })
  await page.addInitScript(() => localStorage.setItem('aichat-theme', 'system'))
  await mockAPI(page)
  await page.goto('/')

  await expect(page.locator('html')).toHaveAttribute('data-theme-preference', 'system')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.emulateMedia({ colorScheme: 'dark' })
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')

  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()
  await expect(page.getByLabel('Color theme')).toHaveValue('system')
  await page.getByLabel('Color theme').selectOption('light')
  await expect(page.locator('html')).toHaveAttribute('data-theme-preference', 'light')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await expect.poll(() => page.evaluate(() => localStorage.getItem('aichat-theme'))).toBe('light')
  await expectNoPageOverflow(page)
})

test('mobile drawer closes with Escape and returns keyboard focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  const menu = page.getByRole('button', { name: 'Open conversations' })
  await menu.click()
  await expect(menu).toHaveAttribute('aria-expanded', 'true')
  await page.keyboard.press('Escape')
  await expect(menu).toHaveAttribute('aria-expanded', 'false')
  await expect(menu).toBeFocused()
})

test('keyboard command palette opens model discovery and restores stable focus', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await mockAPI(page)
  await page.goto('/')
  const composer = page.getByRole('textbox', { name: 'Message', exact: true })
  await composer.focus()

  await page.keyboard.press('Control+k')
  const commands = page.getByRole('dialog', { name: 'Quick actions' })
  const search = commands.getByRole('combobox', { name: 'Search commands' })
  await expect(search).toBeFocused()
  await search.fill('models')
  await expect(commands.getByRole('option', { name: /Browse models/ })).toHaveAttribute(
    'aria-selected', 'true',
  )
  await page.keyboard.press('Enter')

  await expect(commands).toHaveCount(0)
  const explorer = page.getByRole('dialog', { name: 'Choose a model' })
  await expect(explorer.getByRole('button', { name: 'Use Test Vision' })).toBeVisible()
  await expect(explorer.getByRole('button', { name: 'Use Text Only' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: 'Open model explorer' })).toBeFocused()

  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: 'Search commands' }).fill('conversations')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('searchbox', { name: 'Search conversations' })).toBeFocused()
  await expect(page.locator('main')).not.toHaveAttribute('inert', '')
  await expectNoPageOverflow(page)
})

test('touch command palette reaches settings and restores its trigger on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open command palette' }).click()
  const commands = page.getByRole('dialog', { name: 'Quick actions' })
  await expect(commands.getByRole('option')).toHaveCount(7)
  await expectNoPageOverflow(page)
  await page.screenshot({ path: 'test-results/command-palette-320.png' })

  await commands.getByRole('combobox', { name: 'Search commands' }).fill('settings')
  await commands.getByRole('option', { name: /Open Settings/ }).click()
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Close settings' })).toBeFocused()

  const settingsTrigger = page.getByRole('button', { name: 'Open command palette' })
  await settingsTrigger.click()
  await expect(page.getByRole('dialog', { name: 'Quick actions' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(settingsTrigger).toBeFocused()

  await settingsTrigger.click()
  await page.getByRole('combobox', { name: 'Search commands' }).fill('models')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('dialog', { name: 'Choose a model' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: 'Open model explorer' })).toBeFocused()
  await expectNoPageOverflow(page)
})

test('conversation pin and archive controls stay clear and recoverable on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()

  const actions = page.getByRole('button', { name: 'Conversation actions' })
  await actions.click()
  await page.screenshot({ path: 'test-results/conversation-actions-320.png' })
  await page.getByRole('button', { name: 'Pin', exact: true }).click()
  await expect(page.getByTitle('Pinned')).toBeVisible()
  await expect(page.getByRole('status')).toContainText('pinned')

  await actions.click()
  await page.getByRole('button', { name: 'Archive', exact: true }).click()
  await expect(page.getByText('Conversation moved to Archived.')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Archived 1$/ })).toBeVisible()
  await expect(page.getByRole('button', { name: /A useful conversation/ })).toHaveCount(0)

  await page.getByRole('button', { name: /^Archived 1$/ }).click()
  await expect(page.getByRole('button', { name: /A useful conversation/ })).toBeVisible()
  await page.getByRole('button', { name: 'Conversation actions' }).click()
  await page.getByRole('button', { name: 'Restore', exact: true }).click()
  await expect(page.getByText('Conversation restored to Active.')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Active 1$/ })).toBeVisible()
  await expectNoPageOverflow(page)
})

test('conversation history loads signed-cursor pages without mobile overflow', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  const conversations = Array.from({ length: 35 }, (_, index) => ({
    id: index + 10,
    title: `History item ${String(index + 1).padStart(2, '0')}`,
    model_id: 'test/model',
    message_count: index,
    is_pinned: false,
    archived_at: null,
    created_at: `2026-10-05T11:${String(index).padStart(2, '0')}:00Z`,
    updated_at: `2026-10-05T11:${String(index).padStart(2, '0')}:00Z`,
  }))
  await page.route('**/api/conversations/**', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.pathname !== '/api/conversations/' || request.method() !== 'GET') {
      return route.fallback()
    }
    const secondPage = url.searchParams.get('cursor') === 'second-page'
    return route.fulfill({ status: 200, json: {
      results: secondPage ? conversations.slice(30) : conversations.slice(0, 30),
      counts: { active: 35, archived: 0 },
      next_cursor: secondPage ? null : 'second-page',
    } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await expect(page.locator('.convo-item')).toHaveCount(30)
  await expect(page.getByRole('button', { name: /^Active 35$/ })).toBeVisible()
  await page.getByRole('button', { name: 'Load more conversations' }).click()
  await expect(page.locator('.convo-item')).toHaveCount(35)
  await expect(page.getByRole('button', { name: 'Load more conversations' })).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('earlier messages prepend without losing the mobile history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  const message = (id) => ({
    id,
    role: id % 2 ? 'user' : 'assistant',
    content: `History message ${id} ` + 'content '.repeat(30),
    attachments: [],
    created_at: `2026-10-05T10:0${id}:00Z`,
  })
  await page.route('**/api/conversations/1/**', (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (request.method() !== 'GET') return route.fallback()
    if (path === '/api/conversations/1/') {
      return route.fulfill({ status: 200, json: {
        id: 1, title: 'A useful conversation', model_id: 'test/model',
        is_pinned: false, archived_at: null,
        system_prompt: '', temperature: 0.7, max_tokens: 1024,
        messages: [message(5), message(6), message(7)],
        message_page: { count: 7, older_cursor: 'older-page' },
      } })
    }
    if (path === '/api/conversations/1/messages/') {
      return route.fulfill({ status: 200, json: {
        results: [message(2), message(3), message(4)],
        count: 7,
        older_cursor: 'oldest-page',
      } })
    }
    return route.fallback()
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await expect(page.locator('.msg')).toHaveCount(3)
  await page.getByRole('button', { name: /Load earlier messages/ }).click()
  await expect(page.locator('.msg')).toHaveCount(6)
  await expect(page.locator('.msg').first()).toContainText('History message 2')
  await expect(page.getByRole('button', { name: /6 of 7/ })).toBeVisible()
  await expectNoPageOverflow(page)
})

test('private file library loads attachment cursor pages on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  const files = Array.from({ length: 35 }, (_, index) => ({
    id: index + 100,
    kind: 'document',
    original_name: `private-${String(index + 1).padStart(2, '0')}.txt`,
    mime_type: 'text/plain',
    size: 1024,
    url: `/api/attachments/${index + 100}/download/`,
    has_text: true,
    deletable: false,
    created_at: `2026-10-05T09:${String(index).padStart(2, '0')}:00Z`,
  }))
  await page.route('**/api/attachments/**', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.pathname !== '/api/attachments/' || request.method() !== 'GET') {
      return route.fallback()
    }
    if (url.searchParams.get('kind') === 'generated_image') {
      return route.fulfill({ status: 200, json: {
        results: [], count: 0, next_cursor: null,
      } })
    }
    const secondPage = url.searchParams.get('cursor') === 'files-page-2'
    return route.fulfill({ status: 200, json: {
      results: secondPage ? files.slice(30) : files.slice(0, 30),
      count: 35,
      next_cursor: secondPage ? null : 'files-page-2',
    } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Settings', { exact: true }).click()
  await expect(page.locator('.library-row')).toHaveCount(30)
  await page.getByRole('button', { name: 'Load more files' }).click()
  await expect(page.locator('.library-row')).toHaveCount(35)
  await expect(page.getByRole('button', { name: 'Load more files' })).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('retired conversation model is explicit and recoverable on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page, true, 'retired/model')
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()

  await expect(page.getByRole('alert')).toContainText('model is no longer available')
  await expect(page.getByLabel('Chat model')).toHaveValue('retired/model')
  await expect(page.getByLabel('Message')).toBeDisabled()
  await expectNoPageOverflow(page)

  await page.getByRole('button', { name: 'Use Test Vision' }).click()
  await expect(page.getByRole('alert')).toHaveCount(0)
  await expect(page.getByLabel('Chat model')).toHaveValue('test/model')
  await expect(page.getByLabel('Message')).toBeEnabled()
  await expectNoPageOverflow(page)
})

test('invite-only registration requires an invitation code', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 })
  await mockAPI(page, false, 'test/model', 'invite')
  await page.goto('/')
  await page.getByRole('button', { name: 'Create one' }).click()
  await expect(page.getByText('Create an invited account')).toBeVisible()
  await expect(page.getByLabel('Invitation code')).toBeVisible()
  await expectNoPageOverflow(page)
})

test('closed registration exposes no account creation control', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await mockAPI(page, false, 'test/model', 'closed')
  await page.goto('/')
  await expect(page.getByText('New account registration is currently closed.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Create one' })).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('model capabilities drive the mobile attachment picker', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()

  await expect(page.getByText('Images · max 1')).toBeVisible()
  await expect(page.getByText('128K context')).toBeVisible()
  await expect(page.getByText('Probe 2.4s')).toBeVisible()
  await expect(page.getByText('Best for:', { exact: false })).toBeVisible()
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await expect(page.getByRole('button', { name: 'Add images' })).toBeEnabled()
  await expect(page.getByRole('button', { name: 'Add documents' })).toBeEnabled()
  await page.screenshot({ path: 'test-results/attachment-picker-320.png' })

  await page.getByLabel('Chat model').selectOption('text/model')
  await expect(page.getByText('No image input')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Add images' })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Add documents' })).toBeEnabled()
  await expectNoPageOverflow(page)
})

test('switching models makes incompatible pending images explicit and recoverable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'diagram.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()

  await page.getByLabel('Chat model').selectOption('text/model')
  const warning = page.getByRole('alert')
  await expect(warning).toContainText('is not compatible')
  await expect(page.locator('.att-tile.image.incompatible')).toHaveCount(1)
  await expect(page.getByLabel('Incompatible: image input is not supported')).toBeVisible()
  await expect(page.getByTitle('Send')).toBeDisabled()
  await page.getByRole('button', { name: 'Remove incompatible' }).click()
  await expect(warning).toHaveCount(0)
  await expect(page.getByAltText('diagram.png')).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('attachment warning opens compatible models and restores focus safely', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'diagram.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()

  await page.getByLabel('Chat model').selectOption('text/model')
  const warning = page.getByRole('alert')
  await warning.getByRole('button', { name: 'Find compatible model' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  await expect(dialog.getByRole('button', { name: /Fits 1 current file/ })).toHaveAttribute(
    'aria-pressed', 'true',
  )
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toHaveCount(0)
  await page.screenshot({ path: 'test-results/attachment-recovery-390.png' })
  await dialog.getByRole('button', { name: 'Use Test Vision' }).click()

  await expect(page.getByLabel('Chat model')).toHaveValue('test/model')
  await expect(warning).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Open model explorer' })).toBeFocused()
  await expectNoPageOverflow(page)
})

test('attachment warning can exclude files without deleting the private copy', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  let deleteRequests = 0
  page.on('request', (request) => {
    if (request.method() === 'DELETE' && request.url().includes('/api/attachments/900/')) {
      deleteRequests += 1
    }
  })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'diagram.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()

  await page.getByLabel('Chat model').selectOption('text/model')
  const warning = page.getByRole('alert')
  await page.screenshot({ path: 'test-results/attachment-safe-recovery-390.png' })
  expect((await warning.boundingBox())?.height).toBeLessThan(200)
  await warning.getByRole('button', { name: 'Exclude from request' }).click()

  await expect(warning).toHaveCount(0)
  await expect(page.getByAltText('diagram.png')).toBeVisible()
  await expect(page.getByRole('checkbox', { name: 'Include diagram.png in next message' })).not.toBeChecked()
  await expect(page.getByText('1 incompatible attachment was kept private and excluded from the next request.')).toBeVisible()
  expect(deleteRequests).toBe(0)
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('Keep the image out of this request')
  await expect(page.getByTitle('Send')).toBeEnabled()
  await expectNoPageOverflow(page)
})

test('a pending file can be excluded without deleting it or blocking the selected model', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'diagram.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()

  await page.getByLabel('Chat model').selectOption('text/model')
  await expect(page.getByRole('alert')).toContainText('is not compatible')
  await page.getByRole('checkbox', { name: 'Include diagram.png in next message' }).uncheck()
  await expect(page.getByRole('alert')).toHaveCount(0)
  await expect(page.getByAltText('diagram.png')).toBeVisible()
  await page.getByRole('textbox', { name: 'Message', exact: true }).fill('Send without the excluded image')
  await expect(page.getByTitle('Send')).toBeEnabled()
  await expect(page.getByText('0 selected', { exact: false })).toBeVisible()
  await page.getByLabel('Chat model').selectOption('test/model')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await expect(page.getByRole('button', { name: 'Add images' })).toBeEnabled()
  await expect(page.getByText('1/1 image slot', { exact: false })).toBeVisible()
  await expectNoPageOverflow(page)
})

test('document preview renders extracted content as inert text and restores focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.route('**/api/attachments/upload/', (route) => route.fulfill({ status: 201, json: {
    id: 910, kind: 'document', original_name: 'private.txt', mime_type: 'text/plain',
    size: 58, url: '/api/attachments/910/download/', has_text: true, deletable: true,
    deduplicated: false,
  } }))
  await page.goto('/')
  await page.getByLabel('Choose documents').setInputFiles({
    name: 'private.txt', mimeType: 'text/plain', buffer: Buffer.from('private text'),
  })

  const trigger = page.getByRole('button', { name: 'Preview text' })
  await trigger.click()
  const dialog = page.getByRole('dialog', { name: 'Extracted text preview' })
  await expect(dialog).toBeVisible()
  await expect(dialog.locator('pre')).toContainText('<script>window.__previewExecuted = true</script>')
  await expect(dialog.locator('script')).toHaveCount(0)
  expect(await page.evaluate(() => window.__previewExecuted)).toBeUndefined()
  await expectNoPageOverflow(page)
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(trigger).toBeFocused()
})

test('deduplicated uploads reuse one pending tile and explain the result', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  let attempts = 0
  await page.route('**/api/attachments/upload/', (route) => {
    attempts += 1
    return route.fulfill({ status: attempts === 1 ? 201 : 200, json: {
      id: 910, kind: 'document', original_name: 'notes.txt', mime_type: 'text/plain',
      size: 10, url: '/api/attachments/910/download/', has_text: true, deletable: true,
      deduplicated: attempts > 1,
    } })
  })
  await page.goto('/')
  const input = page.getByLabel('Choose documents')
  const file = { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('same bytes') }
  await input.setInputFiles(file)
  await expect(page.locator('.att-tile.doc')).toHaveCount(1)
  await input.setInputFiles(file)

  await expect(page.locator('.att-tile.doc')).toHaveCount(1)
  await expect(page.getByRole('status')).toContainText('existing private copy was reused')
  expect(attempts).toBe(2)
  await expectNoPageOverflow(page)
})

test('model explorer searches, favorites, compares, and persists safely on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()

  const trigger = page.getByRole('button', { name: 'Open model explorer' })
  await trigger.click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText('2 available', { exact: false })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'All 2', exact: true })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Assistants 2', exact: true })).toBeVisible()
  await expect(dialog.getByRole('button', { name: /Coding/ })).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: /Translation/ })).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: /Safety/ })).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: /Specialized/ })).toHaveCount(0)
  const search = page.getByPlaceholder('Search name, vendor, capability…')
  await expect(search).toBeFocused()

  await search.fill('model that does not exist')
  await expect(dialog.getByText('No available models match these filters.')).toBeVisible()
  await page.screenshot({ path: 'test-results/model-empty-recovery-320.png' })
  await dialog.getByRole('button', { name: 'Clear filters' }).click()
  await expect(search).toHaveValue('')
  await expect(search).toBeFocused()
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toBeVisible()

  await dialog.getByLabel('Sort models').selectOption('fastest')
  await expect(dialog.locator('.model-card-title strong').first()).toHaveText('Text Only')
  await expect(dialog.getByText('0.9s probe').first()).toBeVisible()
  await expect(dialog.getByText('Probe latency is one synthetic 1-token availability check')).toBeVisible()

  await dialog.getByRole('button', { name: 'Add Text Only to favorites' }).click()
  await search.fill('Text Only')
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toHaveCount(0)
  await dialog.getByRole('checkbox', { name: 'Compare Text Only' }).check()
  await search.clear()
  await dialog.getByRole('checkbox', { name: 'Compare Test Vision' }).check()
  await expect(dialog.getByText('2/3 selected')).toBeVisible()
  await page.screenshot({ path: 'test-results/model-explorer-320.png' })
  await expectNoPageOverflow(page)

  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(trigger).toBeFocused()
  await trigger.click()
  await dialog.getByRole('button', { name: '★ Favorites' }).click()
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Use Text Only' }).click()
  await expect(page.getByLabel('Chat model')).toHaveValue('text/model')

  const stored = await page.evaluate(() => localStorage.getItem('aichat-model-preferences-v1'))
  expect(stored).toContain('text/model')
  expect(stored).not.toContain('A useful conversation')
})

test('model explorer ignores malformed local preferences', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.addInitScript(() => {
    localStorage.setItem('aichat-model-preferences-v1', '{not-json')
  })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open model explorer' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toBeVisible()
  await expectNoPageOverflow(page)
})

test('model explorer filters models against the currently selected files', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'diagram.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()

  await page.getByRole('button', { name: 'Open model explorer' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  await expect(dialog.getByText('1 selected file', { exact: false })).toBeVisible()
  await expect(dialog.getByText('1 of 2 available models can use all of them')).toBeVisible()
  const visionCard = dialog.getByRole('button', { name: 'Use Test Vision' }).locator('..')
  const textCard = dialog.getByRole('button', { name: 'Use Text Only' }).locator('..')
  await expect(visionCard.getByText('Fits current files')).toBeVisible()
  await expect(textCard.getByText('1 file incompatible')).toBeVisible()
  await expect(textCard.getByText('image input is not supported', { exact: false })).toBeVisible()
  await page.screenshot({ path: 'test-results/model-file-fit-390.png' })

  await dialog.getByRole('button', { name: /Fits 1 current file/ }).click()
  await expect(dialog.getByRole('button', { name: 'Use Test Vision' })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use Text Only' })).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('switching to a lower image-count model blocks overflow before provider work', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page, true, 'multi/model')
  const model = (id, name, maxImages) => ({
    id, name, vendor: 'Test', vision: true, purpose: 'assistant', recommended: true,
    context: 32000, description: `${name} description`, best_for: 'Image analysis',
    capabilities: {
      input_modalities: ['text', 'document', 'image'],
      attachment_extensions: ['pdf', 'txt', 'md', 'docx', 'png'],
      document_extensions: ['pdf', 'txt', 'md', 'docx'], documents_as_text: true,
      image_mime_types: ['image/png'], max_images: maxImages, max_image_bytes: null,
    },
    generation: {
      temperature: { min: 0, max: 1, step: 0.1, default: 0.7 },
      max_tokens: { min: 64, max: 4096, step: 64, default: 1024 },
    },
  })
  await page.route('**/api/models/', (route) => route.fulfill({ status: 200, json: {
    models: [model('multi/model', 'Multi Vision', 2), model('limited/model', 'Limited Vision', 1)],
    default: 'multi/model', availability_checked_at: '2026-10-20T00:00:00Z',
    availability: {
      state: 'verified', checked_at: '2026-10-20T00:00:00Z', inconclusive_models: 0,
      unverified_models: 0, catalog_models: 2, available_models: 2, unavailable_models: 0,
    },
    attachment_limits: {
      max_files_per_message: 8, max_file_bytes: 10485760, max_bytes_per_message: 20971520,
    },
  } }))
  let attachmentId = 920
  await page.route('**/api/attachments/upload/', (route) => {
    attachmentId += 1
    return route.fulfill({ status: 201, json: {
      id: attachmentId, kind: 'image', original_name: `image-${attachmentId}.png`,
      mime_type: 'image/png', size: 68,
      url: `/api/attachments/${attachmentId}/download/`, has_text: false,
      deletable: true, deduplicated: false,
    } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles([
    { name: 'first.png', mimeType: 'image/png', buffer: Buffer.from('first') },
    { name: 'second.png', mimeType: 'image/png', buffer: Buffer.from('second') },
  ])
  await expect(page.locator('.att-tile.image')).toHaveCount(2)
  await page.getByLabel('Chat model').selectOption('limited/model')
  await expect(page.getByRole('alert')).toContainText('1 pending attachment is not compatible')
  await expect(page.locator('.att-tile.image.incompatible')).toHaveCount(1)
  await expect(page.getByLabel('Incompatible: per-request image limit is exceeded')).toBeVisible()
  await expect(page.getByTitle('Send')).toBeDisabled()

  await page.getByRole('button', { name: 'Open model explorer' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  const limitedCard = dialog.getByRole('button', { name: 'Use Limited Vision' }).locator('..')
  await expect(limitedCard.getByText('1 file incompatible')).toBeVisible()
  await expect(limitedCard.getByText('per-request image limit is exceeded', { exact: false })).toBeVisible()
  await expect(dialog.getByText('1 of 2 available models can use all of them')).toBeVisible()
  await expectNoPageOverflow(page)
})

test('history explains images omitted by the selected model count limit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  const image = (id) => ({
    id, kind: 'image', original_name: `history-${id}.png`, mime_type: 'image/png',
    size: 68, url: `/api/attachments/${id}/download/`, has_text: false, deletable: false,
  })
  await page.route(/\/api\/conversations\/1\/(?:\?.*)?$/, (route) => route.fulfill({ status: 200, json: {
    id: 1, title: 'A useful conversation', model_id: 'test/model', message_count: 2,
    is_pinned: false, archived_at: null,
    created_at: '2026-10-05T12:00:00Z', updated_at: '2026-10-05T12:00:00Z',
    messages: [
      { id: 1, role: 'user', content: 'Compare these', attachments: [image(930), image(931)] },
      { id: 2, role: 'assistant', content: 'Done', attachments: [] },
    ],
  } }))

  await page.goto('/')
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByRole('button', { name: /A useful conversation/ }).click()
  await expect(page.getByRole('status')).toContainText(
    "Some earlier images will be omitted because this model's format, size, or per-request image limit",
  )
  await expectNoPageOverflow(page)
})

test('degraded model availability is explicit without disabling last verified models', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await mockAPI(page, true, 'test/model', 'open', {
    state: 'degraded', checked_at: '2026-10-06T00:19:57Z', inconclusive_models: 1,
    unverified_models: 1, catalog_models: 3, available_models: 2, unavailable_models: 1,
  })
  await page.goto('/')

  await expect(page.getByRole('status')).toContainText('1 NVIDIA availability check was inconclusive')
  await expect(page.getByRole('status')).toContainText('1 new model is disabled pending verification')
  await expect(page.getByRole('status')).toContainText('2 of 3 catalog models are currently available')
  await expect(page.getByLabel('Chat model')).toBeEnabled()
  await page.getByRole('button', { name: 'Open model explorer' }).click()
  await expect(page.getByRole('dialog')).toContainText('last verified availability was retained')
  await expectNoPageOverflow(page)
})

test('verified availability explains models hidden by the latest probe', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page, true, 'test/model', 'open', {
    state: 'verified', checked_at: '2026-10-06T00:19:57Z', inconclusive_models: 0,
    unverified_models: 0, catalog_models: 3, available_models: 2, unavailable_models: 1,
  })
  await page.goto('/')

  await expect(page.getByRole('status')).toContainText('2 of 3 catalog models are currently available')
  await expect(page.getByRole('status')).toContainText('1 model is temporarily hidden')
  await page.getByRole('button', { name: 'Open model explorer' }).click()
  await expect(page.getByRole('dialog')).toContainText('2 of 3 available')
  await expectNoPageOverflow(page)
})

test('model comparison remains usable on desktop', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Open model explorer' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a model' })
  await dialog.getByRole('checkbox', { name: 'Compare Test Vision' }).check()
  await dialog.getByRole('checkbox', { name: 'Compare Text Only' }).check()
  await expect(dialog.getByText('2/3 selected')).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Use model' })).toHaveCount(1)
  await expectNoPageOverflow(page)
  await page.screenshot({ path: 'test-results/model-explorer-1440.png' })
})

test('drag and drop attaches a capability-compatible image', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  const composer = page.locator('.composer-wrap')
  await composer.evaluate((element) => {
    const transfer = new DataTransfer()
    transfer.items.add(new File(
      [new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10])],
      'dropped.png',
      { type: 'image/png' },
    ))
    window.__attachmentTransfer = transfer
    element.dispatchEvent(new DragEvent('dragenter', {
      bubbles: true, cancelable: true, dataTransfer: transfer,
    }))
  })
  await expect(page.getByText('Drop to attach')).toBeVisible()
  await composer.evaluate((element) => {
    element.dispatchEvent(new DragEvent('drop', {
      bubbles: true, cancelable: true, dataTransfer: window.__attachmentTransfer,
    }))
    delete window.__attachmentTransfer
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()
  await expect(page.getByText('Drop to attach')).toHaveCount(0)
  await expectNoPageOverflow(page)
})

test('pasting an image respects the selected model capability', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByLabel('Chat model').selectOption('text/model')
  await page.getByLabel('Message').evaluate((element) => {
    const transfer = new DataTransfer()
    transfer.items.add(new File(
      [new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10])],
      'pasted.png',
      { type: 'image/png' },
    ))
    element.dispatchEvent(new ClipboardEvent('paste', {
      bubbles: true, cancelable: true, clipboardData: transfer,
    }))
  })
  await expect(page.getByText(".png isn't supported here.")).toBeVisible()
  await expect(page.getByAltText('diagram.png')).toHaveCount(0)
})

test('failed upload is retryable without choosing the file again', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  let attempts = 0
  await page.route('**/api/attachments/upload/', (route) => {
    attempts += 1
    if (attempts === 1) {
      return route.fulfill({ status: 503, json: { error: 'Temporary upload failure.' } })
    }
    return route.fulfill({ status: 201, json: {
      id: 901, kind: 'image', original_name: 'retry.png', mime_type: 'image/png',
      size: 68, url: '/api/attachments/901/download/', has_text: false, deletable: true,
    } })
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'retry.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByText('Temporary upload failure.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible()
  await page.screenshot({ path: 'test-results/upload-retry-390.png' })
  await page.getByRole('button', { name: 'Retry' }).click()
  await expect(page.getByAltText('retry.png')).toBeVisible()
  expect(attempts).toBe(2)
  await expectNoPageOverflow(page)
})

test('in-flight upload can be canceled without becoming pending', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  let uploadedAttemptId = null
  let canceledAttemptId = null
  await page.route('**/api/attachments/upload/', async (route) => {
    uploadedAttemptId = route.request().postData()?.match(
      /name="upload_attempt_id"\r\n\r\n([0-9a-f-]{36})/,
    )?.[1]
    await new Promise((resolve) => setTimeout(resolve, 800))
    try {
      await route.fulfill({ status: 201, json: {
        id: 902, kind: 'image', original_name: 'slow.png', mime_type: 'image/png',
        size: 68, url: '/api/attachments/902/download/', has_text: false, deletable: true,
      } })
    } catch { /* the browser canceled the intercepted request */ }
  })
  await page.route('**/api/attachments/upload/*/', async (route) => {
    canceledAttemptId = new URL(route.request().url()).pathname.split('/').at(-2)
    await route.fulfill({ status: 204, body: '' })
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'slow.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByText('Upload canceled')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible()
  await expect(page.getByAltText('slow.png')).toHaveCount(0)
  await expect.poll(() => uploadedAttemptId).toMatch(/^[0-9a-f-]{36}$/)
  await expect.poll(() => canceledAttemptId).toBe(uploadedAttemptId)
})

test('logout clears pending attachment previews from browser memory', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockAPI(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Add attachments' }).click()
  await page.getByLabel('Choose images').setInputFiles({
    name: 'private.png',
    mimeType: 'image/png',
    buffer: Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'),
  })
  await expect(page.getByAltText('diagram.png')).toBeVisible()
  await page.getByRole('button', { name: 'Open conversations' }).click()
  await page.getByTitle('Sign out').click()
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  await expect(page.getByAltText('diagram.png')).toHaveCount(0)
})
