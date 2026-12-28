-- Stores a policy bundle if it is newer, or the same policy with a longer lease. The caller
-- has checked the signature. An equal bundle is reported as OK, because a relay that
-- stopped before announcing it must be able to try again.
local key = prefix .. 'bundle:latest'
local cur = redis.call('HMGET', key, 'version', 'sha', 'lease')
if cur[1] then
  local version, lease = tonumber(cur[1]), tonumber(cur[3])
  if a.version < version then return { 'OLD' } end
  if a.version == version then
    if a.sha ~= cur[2] then return { 'CONFLICT' } end
    if a.lease <= lease then return { 'OK' } end
  end
end
redis.call('HSET', key, 'version', int(a.version), 'sha', a.sha, 'lease', int(a.lease), 'bundle', a.bundle)
return { 'OK' }
