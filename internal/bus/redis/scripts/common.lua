-- Shared by every script. KEYS[1] is always the tenant's ready marker, and every other key
-- starts with the same prefix, so a script can never touch another tenant or a global key.
--
-- Lua numbers are floats, exact for whole numbers up to 2^53. The caller keeps amounts and
-- caps within 2^52, so that a sum stays exact. Never pass a number to redis.call: Lua
-- would round it to 14 digits. Use int() first.
local prefix = string.match(KEYS[1], '^(.*:)coord:ready$')
local a = cjson.decode(ARGV[1])

local function int(n) return string.format('%.0f', n) end

local now = a.now
if not now then
  local t = redis.call('TIME')
  now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local RETRY_WINDOW = 10 * 60 * 1000
local SETTLED_TTL = 60 * 60 * 1000

local open_key = prefix .. 'open'
local function res_key(id) return prefix .. 'res:' .. id end
local function same_key(print) return prefix .. 'same:' .. print end

local function ready() return redis.call('EXISTS', KEYS[1]) == 1 end

local function revoked()
  local r = redis.call('HMGET', prefix .. 'revoked', 'tenant', 'agent:' .. a.agent, 'token:' .. a.token)
  return r[1] or r[2] or r[3]
end

-- A bucket is one quota's rolling window: a sorted set of reservations by the time they
-- were sent, and a hash with their cents and the sum. A reservation that was not sent yet
-- has the time "+inf", so it cannot age out while it waits for approval.
local function bucket_drop(key, id)
  if redis.call('ZREM', key, id) == 0 then return end
  local cents = redis.call('HGET', key .. ':cents', id)
  if cents then
    redis.call('HINCRBY', key .. ':cents', 'sum', '-' .. cents)
    redis.call('HDEL', key .. ':cents', id)
  end
end

local function extend(key, ttl)
  if redis.call('PTTL', key) < ttl then redis.call('PEXPIRE', key, int(ttl)) end
end

-- Adds the reservation to every quota it is not in yet, or to none if one has no room.
-- Returns the IDs of the full quotas.
local function buckets_add(id, score, hold)
  local full, missing = {}, {}
  for _, q in ipairs(a.quotas) do
    for _, old in ipairs(redis.call('ZRANGEBYSCORE', q.key, '-inf', int(now - q.window))) do
      bucket_drop(q.key, old)
    end
    if not redis.call('ZSCORE', q.key, id) then
      missing[#missing + 1] = q
      local sum = tonumber(redis.call('HGET', q.key .. ':cents', 'sum') or '0')
      if (q.max_calls and redis.call('ZCARD', q.key) + 1 > q.max_calls)
        or (q.max_cents and sum + a.cents > q.max_cents) then
        full[#full + 1] = q.id
      end
    end
  end
  if #full > 0 then return full end
  for _, q in ipairs(missing) do
    redis.call('ZADD', q.key, score, id)
    if a.cents > 0 then
      redis.call('HSET', q.key .. ':cents', id, int(a.cents))
      redis.call('HINCRBY', q.key .. ':cents', 'sum', int(a.cents))
    end
    extend(q.key, q.window + hold)
    extend(q.key .. ':cents', q.window + hold)
  end
  return full
end

-- A reservation remembers its buckets as a JSON object of key to window. It must outlive
-- all of them, also one that the policy gained later, or a call in doubt is forgotten while
-- it still counts.
local function buckets_of(id)
  return cjson.decode(redis.call('HGET', res_key(id), 'buckets') or '{}')
end

local function buckets_remember(id)
  local buckets = buckets_of(id)
  for _, q in ipairs(a.quotas) do buckets[q.key] = int(q.window) end
  local keep = math.max(a.keep, tonumber(redis.call('HGET', res_key(id), 'keep') or '0'))
  redis.call('HSET', res_key(id), 'buckets', cjson.encode(buckets), 'keep', int(keep))
  extend(res_key(id), keep + a.hold)
  if a.print then extend(same_key(a.print), keep + a.hold) end
end

local function finish(id, state)
  redis.call('ZREM', open_key, id)
  redis.call('HSET', res_key(id), 'state', state)
  redis.call('PEXPIRE', res_key(id), int(SETTLED_TTL))
end

-- A ticket asks a person to approve a call. The waiting runtime hears of every change.
local function ticket_key(id) return prefix .. 'hitl_state:' .. id end
local function call_key(print) return prefix .. 'hitl_call:' .. print end

local function ticket_set(id, state)
  redis.call('HSET', ticket_key(id), 'state', state)
  -- A denial also answers identical calls until the ticket expires.
  if state == 'EXPIRED' or state == 'CONSUMED' then
    redis.call('DEL', call_key(redis.call('HGET', ticket_key(id), 'print')))
  end
  redis.call('PUBLISH', prefix .. 'hitl:' .. id, state)
end

local function release(id)
  local ticket = redis.call('HGET', res_key(id), 'ticket')
  if ticket then
    local state = redis.call('HGET', ticket_key(ticket), 'state')
    if state == 'PENDING' or state == 'APPROVED' then ticket_set(ticket, 'EXPIRED') end
  end
  for key in pairs(buckets_of(id)) do bucket_drop(key, id) end
  finish(id, 'RELEASED')
end

local function in_doubt(id)
  redis.call('ZREM', open_key, id)
  redis.call('HSET', res_key(id), 'state', 'IN_DOUBT')
end

-- Finds identical writes that were sent and are not settled: one that is still running,
-- and the latest one in doubt. Settled ones leave the set here.
local function find_same(print, self)
  local running, doubt
  for _, id in ipairs(redis.call('SMEMBERS', same_key(print))) do
    if id ~= self then
      local r = redis.call('HMGET', res_key(id), 'state', 'sent', 'audit', 'retry_safe')
      local found = { id = id, sent = tonumber(r[2]), audit = r[3], retry_safe = r[4] == '1' }
      if r[1] == 'RESERVED' then
        running = found
      elseif r[1] == 'IN_DOUBT' then
        if not doubt or found.sent > doubt.sent then doubt = found end
      else
        redis.call('SREM', same_key(print), id)
      end
    end
  end
  return running, doubt
end
