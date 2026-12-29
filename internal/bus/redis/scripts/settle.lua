-- Moves a reservation to a.to and returns the state it is in afterwards. Once a call is in
-- doubt, only a.reconcile can release it: a retry that is refused may just mean that the
-- first attempt went through.
--
-- It waits for a restore, which could otherwise bring the call back as one in doubt.
if not ready() then return { 'UNINITIALIZED' } end
local r = redis.call('HMGET', res_key(a.id), 'state', 'sent')
local state, sent = r[1], r[2]

if a.unsent and sent then return { 'OK', state } end

if a.reconcile then
  if state ~= 'IN_DOUBT' then return { 'NOT_RESERVED' } end
elseif state == 'RESERVED' then
  if not sent and a.to ~= 'RELEASED' then return { 'NOT_RESERVED' } end
elseif state == 'IN_DOUBT' then
  if a.to ~= 'COMMITTED' then return { 'OK', state } end
elseif state == a.to or state == 'COMMITTED' then
  -- A commit is final. A parallel retry that was refused does not change it.
  return { 'OK', state }
else
  return { 'NOT_RESERVED' }
end

if a.to == 'RELEASED' then
  release(a.id)
elseif a.to == 'COMMITTED' then
  finish(a.id, 'COMMITTED')
else
  in_doubt(a.id)
end
return { 'OK', a.to }
