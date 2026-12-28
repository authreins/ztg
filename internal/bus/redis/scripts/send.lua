-- The last check before a call goes out. After this, only a proven rejection releases it.
if not ready() then return { 'UNINITIALIZED' } end
local r = redis.call('HMGET', res_key(a.id), 'state', 'sent', 'attempt', 'print', 'deadline', 'retry_safe', 'keep')
local state, sent, attempt, print = r[1], tonumber(r[2] or ''), r[3], r[4]

if attempt == a.attempt then return { 'OK' } end -- the reply got lost
if state == 'RESERVED' and not sent then
  if revoked() then
    release(a.id)
    return { 'REVOKED' }
  end
  if now >= tonumber(r[5]) then
    release(a.id)
    return { 'NOT_RESERVED' }
  end
  if print then
    local running, doubt = find_same(print, a.id)
    local first = running or doubt
    if first then
      release(a.id)
      return { running and 'RUNNING' or 'IN_DOUBT', first.id, first.audit }
    end
  end
  redis.call('HSET', res_key(a.id), 'sent', int(now))
  redis.call('ZADD', open_key, int(now + a.timeout), a.id)
elseif state == 'IN_DOUBT' and r[6] == '1' and now - sent <= RETRY_WINDOW then
  if revoked() then return { 'REVOKED' } end
else
  return { 'NOT_RESERVED' }
end

local keep = tonumber(r[7]) + a.timeout
redis.call('HSET', res_key(a.id), 'attempt', a.attempt)
redis.call('PEXPIRE', res_key(a.id), int(keep))
if print then
  redis.call('SADD', same_key(print), a.id)
  extend(same_key(print), keep)
end
-- The budget counts from now.
for key, window in pairs(buckets_of(a.id)) do
  redis.call('ZADD', key, 'XX', int(now), a.id)
  extend(key, tonumber(window))
  extend(key .. ':cents', tonumber(window))
end
return { 'OK' }
