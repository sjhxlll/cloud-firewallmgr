<?php

namespace app\lib\firewall;

use app\lib\FirewallInterface;
use app\lib\client\HuaweiCloud as HuaweiClient;
use Exception;

class huawei implements FirewallInterface
{
    private $AccessKeyId;
    private $SecretAccessKey;
    private $project_id;
    private $proxy = false;
    private $error;

    const IAM_ENDPOINT = 'iam.myhuaweicloud.com';

    public function __construct($config)
    {
        $this->AccessKeyId = $config['AccessKeyId'];
        $this->SecretAccessKey = $config['SecretAccessKey'];
        $this->project_id = $config['project_id'] ?? '';
        $this->proxy = isset($config['proxy']) && $config['proxy'] == 1;
    }

    public function getError()
    {
        return $this->error;
    }

    private function vpcEndpoint($region)
    {
        return 'vpc.' . $region . '.myhuaweicloud.com';
    }

    private function request($endpoint, $method, $path, $query = null, $params = null)
    {
        try {
            $client = new HuaweiClient($this->AccessKeyId, $this->SecretAccessKey, $endpoint, $this->proxy);
            return $client->request($method, $path, $query, $params);
        } catch (Exception $e) {
            $this->error = $e->getMessage();
            return false;
        }
    }

    public function check()
    {
        // 通过 IAM 校验 AccessKey 是否有效（无需 project_id 与地域）
        $data = $this->request(self::IAM_ENDPOINT, 'GET', '/v3/auth/projects');
        return $data !== false && isset($data['projects']);
    }

    public function getSecurityGroupList($region, $pageNumber = 1, $pageSize = 20, $keyword = null)
    {
        $query = ['limit' => '200'];
        if ($keyword !== null && $keyword !== '') {
            $query['name'] = $keyword;
        }
        $data = $this->request($this->vpcEndpoint($region), 'GET', '/v1/' . $this->project_id . '/security-groups', $query);
        if ($data === false) return false;
        $list = [];
        foreach ($data['security_groups'] ?? [] as $row) {
            $list[] = [
                'GroupId' => $row['id'],
                'Name' => $row['name'],
                'Description' => $row['description'] ?? '',
                'VpcId' => $row['vpc_id'] ?? '',
                'Type' => '',
                'InstanceCount' => null,
                'CreateTime' => $row['created_at'] ?? '',
            ];
        }
        return ['total' => count($list), 'list' => $list];
    }

    public function getRuleList($region, $groupId)
    {
        $query = ['security_group_id' => $groupId];
        $data = $this->request($this->vpcEndpoint($region), 'GET', '/v1/' . $this->project_id . '/security-group-rules', $query);
        if ($data === false) return false;
        $list = [];
        foreach ($data['security_group_rules'] ?? [] as $row) {
            $protocol = strtolower($row['protocol'] ?? '');
            if ($protocol === '') $protocol = 'all';
            $list[] = [
                'RuleId' => $row['id'],
                'Direction' => ($row['direction'] ?? 'ingress') == 'egress' ? 'egress' : 'ingress',
                'Protocol' => $protocol,
                'Port' => $this->portToStr($protocol, $row['port_range_min'] ?? null, $row['port_range_max'] ?? null),
                'Cidr' => $row['remote_ip_prefix'] ?? '',
                'GroupId' => $row['remote_group_id'] ?? '',
                'GroupName' => '',
                'Action' => 'accept',
                'Priority' => null,
                'Description' => $row['description'] ?? '',
                'CreateTime' => $row['created_at'] ?? '',
            ];
        }
        return $list;
    }

    public function addRule($region, $groupId, $rule)
    {
        $protocol = strtolower($rule['Protocol'] ?? 'tcp');
        $body = [
            'security_group_rule' => [
                'security_group_id' => $groupId,
                'direction' => ($rule['Direction'] ?? 'ingress') == 'egress' ? 'egress' : 'ingress',
                'ethertype' => 'IPv4',
                'protocol' => $protocol == 'all' ? '' : $protocol,
            ],
        ];
        if (!empty($rule['Cidr'])) {
            $body['security_group_rule']['remote_ip_prefix'] = $rule['Cidr'];
        } elseif (!empty($rule['GroupId'])) {
            $body['security_group_rule']['remote_group_id'] = $rule['GroupId'];
        }
        if (!empty($rule['Description'])) {
            $body['security_group_rule']['description'] = $rule['Description'];
        }
        [$min, $max] = $this->strToPortRange($protocol, $rule['Port'] ?? '');
        if ($min !== null) {
            $body['security_group_rule']['port_range_min'] = $min;
            $body['security_group_rule']['port_range_max'] = $max;
        }
        $data = $this->request($this->vpcEndpoint($region), 'POST', '/v1/' . $this->project_id . '/security-group-rules', null, $body);
        if ($data && isset($data['security_group_rule']['id'])) {
            return $data['security_group_rule']['id'];
        }
        return false;
    }

    public function deleteRule($region, $groupId, $rule)
    {
        if (empty($rule['RuleId'])) return false;
        $data = $this->request($this->vpcEndpoint($region), 'DELETE', '/v1/' . $this->project_id . '/security-group-rules/' . $rule['RuleId']);
        return $data !== false;
    }

    public function createSecurityGroup($region, $name, $description = '')
    {
        $body = ['security_group' => ['name' => $name]];
        if ($description !== '') {
            $body['security_group']['description'] = $description;
        }
        $data = $this->request($this->vpcEndpoint($region), 'POST', '/v1/' . $this->project_id . '/security-groups', null, $body);
        if ($data && isset($data['security_group']['id'])) {
            return $data['security_group']['id'];
        }
        return false;
    }

    public function deleteSecurityGroup($region, $groupId)
    {
        $data = $this->request($this->vpcEndpoint($region), 'DELETE', '/v1/' . $this->project_id . '/security-groups/' . $groupId);
        return $data !== false;
    }

    private function strToPortRange($protocol, $port)
    {
        $protocol = strtolower($protocol);
        if ($protocol == 'all' || $protocol == 'icmp' || $protocol == 'icmpv6' || $protocol == 'gre') {
            return [null, null];
        }
        $port = trim((string)$port);
        if ($port === '' || strtolower($port) == 'all') {
            return [null, null];
        }
        if (preg_match('/^(\d+)\s*-\s*(\d+)$/', $port, $m)) {
            return [intval($m[1]), intval($m[2])];
        }
        if (preg_match('/^(\d+)\s*\/\s*(\d+)$/', $port, $m)) {
            return [intval($m[1]), intval($m[2])];
        }
        if (preg_match('/^\d+$/', $port)) {
            return [intval($port), intval($port)];
        }
        return [null, null];
    }

    private function portToStr($protocol, $min, $max)
    {
        if ($protocol == 'all' || $protocol == 'icmp' || $protocol == 'icmpv6') {
            return '';
        }
        if ($min === null || $max === null || $min === '' || $max === '') {
            return '';
        }
        if ($min == $max) {
            return (string)$min;
        }
        return $min . '-' . $max;
    }
}
