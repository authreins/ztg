-- Applies a kill-switch change unless a newer one was already applied, because several
-- relays may deliver changes out of order.
local versions = prefix .. 'revoked:version'
if tonumber(redis.call('HGET', versions, a.target) or '0') >= a.version then return { 'STALE' } end
redis.call('HSET', versions, a.target, int(a.version))
if a.on then
  redis.call('HSET', prefix .. 'revoked', a.target, '1')
else
  redis.call('HDEL', prefix .. 'revoked', a.target)
end
return { 'OK' }
