-- Puts back the calls that Postgres remembers, in several steps, and then sets the ready
-- marker. The restore's own marker gets lost together with the data, so a restore that
-- was running at that time cannot finish.
if ready() then return { 'OK' } end -- another ztg-control was faster
local mark = prefix .. 'coord:restoring'
if a.on then
  redis.call('HSET', mark, a.id, '1')
  redis.call('PEXPIRE', mark, int(a.hold))
  return { 'OK' }
end
if redis.call('HEXISTS', mark, a.id) == 0 then return { 'UNINITIALIZED' } end

for _, c in ipairs(a.calls or {}) do
  if redis.call('EXISTS', res_key(c.id)) == 0 then
    local buckets, keep = {}, a.keep
    for _, q in ipairs(c.quotas) do
      buckets[q.key] = int(q.window)
      keep = math.max(keep, q.window)
      local left = c.sent + q.window - now
      if left > 0 and not redis.call('ZSCORE', q.key, c.id) then
        redis.call('ZADD', q.key, int(c.sent), c.id)
        if c.cents > 0 then
          redis.call('HSET', q.key .. ':cents', c.id, int(c.cents))
          redis.call('HINCRBY', q.key .. ':cents', 'sum', int(c.cents))
        end
        extend(q.key, left)
        extend(q.key .. ':cents', left)
      end
    end
    local left = c.sent + keep - now
    if c.in_doubt and left > 0 then
      -- It is never retried, because Postgres does not know whether that is safe.
      redis.call('HSET', res_key(c.id), 'state', 'IN_DOUBT', 'audit', c.audit, 'sent', int(c.sent),
        'retry_safe', '0', 'agent', c.agent, 'keep', int(keep), 'buckets', cjson.encode(buckets))
      redis.call('PEXPIRE', res_key(c.id), int(left))
      if c.print then
        redis.call('HSET', res_key(c.id), 'print', c.print)
        redis.call('SADD', same_key(c.print), c.id)
        extend(same_key(c.print), left)
      end
    end
  end
end
if a.done then
  redis.call('SET', KEYS[1], '1')
  redis.call('DEL', mark)
end
return { 'OK' }
