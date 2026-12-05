<?php

namespace app\lib;

interface FirewallInterface
{
    function getError();

    function check();

    function getSecurityGroupList($region, $pageNumber = 1, $pageSize = 20, $keyword = null);

    function getRuleList($region, $groupId);

    function addRule($region, $groupId, $rule);

    function deleteRule($region, $groupId, $rule);

    function createSecurityGroup($region, $name, $description = '');

    function deleteSecurityGroup($region, $groupId);
}
