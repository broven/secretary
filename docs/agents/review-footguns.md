# Review footguns

- 审批长轮询要分别测首包前超时、同 request_id 并发、同毫秒状态排序和发卡异常；
  任何异常出口都不能留下假 pending（来源：secretary#25 审查）。
