-- Applies a kill-switch change unless a newer one was already applied, because several
-- relays may deliver changes out of order. Turning it on also releases every call that
-- waits to be sent, and returns them like sweep.lua.
local versions = prefix .. 'revoked:version'
if tonumber(redis.call('HGET', versions, a.target) or '0') >= a.version then return {} end
redis.call('HSET', versions, a.target, int(a.version))
if a.on then
  redis.call('HSET', prefix .. 'revoked', a.target, '1')
  local out = {}
  for _, id in ipairs(redis.call('ZRANGE', open_key, '0', '-1')) do
    local r = redis.call('HMGET', res_key(id), 'agent', 'token', 'sent')
    if not r[3] and r[1] and (a.target == 'tenant' or a.target == 'agent:' .. r[1] or a.target == 'token:' .. r[2]) then
      release(id)
      out[#out + 1] = id
      out[#out + 1] = 'RELEASED'
    end
  end
  return out
else
  redis.call('HDEL', prefix .. 'revoked', a.target)
end
return {}
