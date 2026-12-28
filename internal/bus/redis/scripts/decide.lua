-- Records a person's answer to a ticket, once. A repeated or late answer changes nothing.
if not ready() then return { 'UNINITIALIZED' } end
local t = redis.call('HMGET', ticket_key(a.approval), 'state', 'res', 'deadline')
if t[1] ~= 'PENDING' then return { 'OK' } end
if now >= tonumber(t[3]) then
  release(t[2])
elseif a.on then
  redis.call('HSET', ticket_key(a.approval), 'permit', a.permit)
  ticket_set(a.approval, 'APPROVED')
else
  ticket_set(a.approval, 'DENIED')
  release(t[2])
end
return { 'OK' }
