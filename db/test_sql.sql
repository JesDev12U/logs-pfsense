use pfsense_monitoring;

select * from activity_log;
select * from block_events;
select * from page_blocks;
select * from users;

SELECT 
    HEX(id) as id_legible, 
    INET6_NTOA(ip_address) as ip_legible, 
    user_alias 
FROM users;
