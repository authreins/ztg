if not ready() then return { 'UNINITIALIZED' } end
if revoked() then return { 'REVOKED' } end
-- The client library may send a script again if the reply got lost.
if redis.call('EXISTS', res_key(a.id)) == 1 then return { 'OK', a.id } end

if a.write then
  local running, doubt = find_same(a.print, a.id)
  if running then return { 'RUNNING', running.id, running.audit } end
  if doubt then
    if not (a.retry_safe and doubt.retry_safe and now - doubt.sent <= RETRY_WINDOW) then
      return { 'IN_DOUBT', doubt.id, doubt.audit }
    end
    -- The first attempt normally still counts. If a short window has dropped it, it needs
    -- room again.
    local full = buckets_add(doubt.id, int(now), a.hold)
    if #full > 0 then return { 'FULL', unpack(full) } end
    buckets_remember(doubt.id)
    return { 'RETRY', doubt.id }
  end
end

local full = buckets_add(a.id, '+inf', a.hold)
if #full > 0 then return { 'FULL', unpack(full) } end

redis.call('HSET', res_key(a.id), 'state', 'RESERVED', 'audit', a.audit, 'keep', int(a.keep),
  'deadline', int(now + a.hold), 'retry_safe', a.retry_safe and '1' or '0')
buckets_remember(a.id)
if a.write then redis.call('HSET', res_key(a.id), 'print', a.print) end
redis.call('PEXPIRE', res_key(a.id), int(a.hold + a.keep))
redis.call('ZADD', open_key, int(now + a.hold), a.id)
return { 'OK', a.id }
