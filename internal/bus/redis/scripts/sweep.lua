-- Cleans up after a runtime that stopped halfway: a call that was never sent gives its
-- budget back, and one that was sent is in doubt.
local out = {}
for _, id in ipairs(redis.call('ZRANGEBYSCORE', open_key, '-inf', int(now), 'LIMIT', '0', '100')) do
  local r = redis.call('HMGET', res_key(id), 'state', 'sent')
  if r[1] ~= 'RESERVED' then
    redis.call('ZREM', open_key, id)
  elseif r[2] then
    in_doubt(id)
    out[#out + 1] = id
    out[#out + 1] = 'IN_DOUBT'
  else
    release(id)
    out[#out + 1] = id
    out[#out + 1] = 'RELEASED'
  end
end
return out
