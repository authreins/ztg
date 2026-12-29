if not ready() then return { 'UNINITIALIZED' } end
if revoked() then return { 'REVOKED' } end

-- The reply for a reservation, with its ticket if it waits for approval.
local function held(id)
  local r = redis.call('HMGET', res_key(id), 'audit', 'ticket')
  local audit, ticket = r[1], r[2]
  if not ticket then return { 'OK', id, audit } end
  local t = redis.call('HMGET', ticket_key(ticket), 'state', 'deadline')
  return { t[1] == 'DENIED' and 'DENIED' or 'HELD', id, audit, ticket, t[1], t[2] }
end

-- The client library may send a script again if the reply got lost.
if redis.call('EXISTS', res_key(a.id)) == 1 then return held(a.id) end

if a.write then
  local running, doubt = find_same(a.print, a.id)
  if running then return { 'RUNNING', running.id, running.audit } end
  if doubt then
    -- If the policy asks for approval by now, only a call that was approved may repeat.
    local approved = not a.approval or redis.call('HEXISTS', res_key(doubt.id), 'ticket') == 1
    if not (approved and a.retry_safe and doubt.retry_safe and now - doubt.sent <= RETRY_WINDOW) then
      return { 'IN_DOUBT', doubt.id, doubt.audit }
    end
    -- The first attempt normally still counts. If a short window has dropped it, it needs
    -- room again.
    local full = buckets_add(doubt.id, int(now), a.hold)
    if #full > 0 then return { 'FULL', unpack(full) } end
    buckets_remember(doubt.id)
    return { 'RETRY', doubt.id, doubt.audit }
  end
end

-- An identical call that already waits, or was answered, is joined.
local ticket = a.approval and redis.call('GET', call_key(a.print))
if ticket then
  local t = redis.call('HMGET', ticket_key(ticket), 'state', 'res', 'deadline')
  if now < tonumber(t[3]) then
    if t[1] ~= 'DENIED' then
      -- The policy may have gained quotas since.
      local full = buckets_add(t[2], '+inf', a.hold)
      if #full > 0 then return { 'FULL', unpack(full) } end
      buckets_remember(t[2])
    end
    return held(t[2])
  end
  if t[1] ~= 'DENIED' then release(t[2]) end
end

local full = buckets_add(a.id, '+inf', a.hold)
if #full > 0 then return { 'FULL', unpack(full) } end

redis.call('HSET', res_key(a.id), 'state', 'RESERVED', 'audit', a.audit,
  'deadline', int(now + a.hold), 'retry_safe', a.retry_safe and '1' or '0',
  'agent', a.agent, 'token', a.token)
buckets_remember(a.id)
if a.write then redis.call('HSET', res_key(a.id), 'print', a.print) end
redis.call('ZADD', open_key, int(now + a.hold), a.id)
if a.approval then
  redis.call('HSET', res_key(a.id), 'ticket', a.approval)
  redis.call('HSET', ticket_key(a.approval), 'state', 'PENDING', 'res', a.id, 'print', a.print, 'deadline', int(now + a.hold))
  redis.call('PEXPIRE', ticket_key(a.approval), int(a.hold + SETTLED_TTL))
  redis.call('SET', call_key(a.print), a.approval, 'PX', int(a.hold))
end
return held(a.id)
