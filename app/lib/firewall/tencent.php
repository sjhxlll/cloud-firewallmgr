<?php

namespace app\lib\firewall;

use app\lib\FirewallInterface;
use app\lib\client\TencentCloud as TencentClient;
use Exception;

class tencent implements FirewallInterface
{
    private $SecretId;
    private $SecretKey;
    private $endpoint = 'vpc.tencentcloudapi.com';
    private $service = 'vpc';
    private $version = '2017-03-12';
    private $proxy = false;
    private $error;

    public function __construct($config)
    {
        $this->SecretId = $config['SecretId'];
        $this->SecretKey = $config['SecretKey'];
        $this->proxy = isset($config['proxy']) && $config['proxy'] == 1;
    }

    public function getError()
    {
        return $this->error;
    }

    private function client($region = null)
    {
        return new TencentClient($this->SecretId, $this->SecretKey, $this->endpoint, $this->service, $this->version, $region, $this->proxy);
    }

    private function request($action, $param, $region = null)
    {
        try {
            return $this->client($region)->request($action, $param);
        } catch (Exception $e) {
            $this->error = $e->getMessage();
            return false;
        }
    }

    public function check()
    {
        // 腾讯云 VPC 接口均需携带 Region，用默认地域校验密钥有效性
        $data = $this->request('DescribeSecurityGroups', [], 'ap-guangzhou');
        return $data !== false;
    }

    public function getSecurityGroupList($region, $pageNumber = 1, $pageSize = 20, $keyword = null)
    {
        $param = [
            'Offset' => '0',
            'Limit' => '100',
        ];
        if ($keyword !== null && $keyword !== '') {
            $param['Filters'] = [
                ['Name' => 'security-group-name', 'Values' => [$keyword]],
            ];
        }
        $data = $this->request('DescribeSecurityGroups', $param, $region);
        if ($data && isset($data['SecurityGroupSet'])) {
            $list = [];
            foreach ($data['SecurityGroupSet'] as $row) {
                $list[] = [
                    'GroupId' => $row['SecurityGroupId'],
                    'Name' => $row['SecurityGroupName'],
                    'Description' => $row['SecurityGroupDesc'] ?? '',
                    'VpcId' => '',
                    'Type' => $row['IsDefault'] ? '默认' : '',
                    'InstanceCount' => null,
                    'CreateTime' => $row['CreatedTime'] ?? '',
                ];
            }
            return ['total' => count($list), 'list' => $list];
        }
        return false;
    }

    public function getRuleList($region, $groupId)
    {
        $data = $this->request('DescribeSecurityGroupPolicies', ['SecurityGroupId' => $groupId], $region);
        if ($data === false) return false;
        $list = [];
        $set = $data['SecurityGroupPolicySet'] ?? [];
        foreach (['Ingress' => 'ingress', 'Egress' => 'egress'] as $key => $direction) {
            $rows = $set[$key] ?? [];
            foreach ($rows as $row) {
                $list[] = [
                    'RuleId' => isset($row['PolicyIndex']) ? $row['PolicyIndex'] : null,
                    'PolicyIndex' => $row['PolicyIndex'] ?? null,
                    'Direction' => $direction,
                    'Protocol' => strtolower($row['Protocol'] ?? 'all'),
                    'Port' => $this->portToStr($row['Port'] ?? ''),
                    'Cidr' => $row['CidrBlock'] ?? ($row['Ipv6CidrBlock'] ?? ''),
                    'GroupId' => $row['SecurityGroupId'] ?? '',
                    'GroupName' => '',
                    'Action' => strtolower($row['Action'] ?? 'accept'),
                    'Priority' => null,
                    'Description' => $row['PolicyDescription'] ?? '',
                    'CreateTime' => $row['ModifyTime'] ?? '',
                ];
            }
        }
        return $list;
    }

    public function addRule($region, $groupId, $rule)
    {
        $direction = ($rule['Direction'] ?? 'ingress') == 'egress' ? 'egress' : 'ingress';
        $policy = [
            'Protocol' => strtoupper($rule['Protocol'] ?? 'tcp'),
            'Port' => $this->strToPort($rule['Protocol'] ?? 'tcp', $rule['Port'] ?? ''),
            'Action' => ($rule['Action'] ?? 'accept') == 'drop' ? 'DROP' : 'ACCEPT',
        ];
        if (!empty($rule['Cidr'])) {
            $policy['CidrBlock'] = $rule['Cidr'];
        } elseif (!empty($rule['GroupId'])) {
            $policy['SecurityGroupId'] = $rule['GroupId'];
        }
        if (!empty($rule['Description'])) {
            $policy['PolicyDescription'] = $rule['Description'];
        }
        $set = $direction == 'ingress' ? ['Ingress' => [$policy]] : ['Egress' => [$policy]];
        $data = $this->request('CreateSecurityGroupPolicies', ['SecurityGroupId' => $groupId, 'SecurityGroupPolicySet' => $set], $region);
        return $data !== false;
    }

    public function deleteRule($region, $groupId, $rule)
    {
        $direction = ($rule['Direction'] ?? 'ingress') == 'egress' ? 'egress' : 'ingress';
        $policy = [
            'Protocol' => strtoupper($rule['Protocol'] ?? 'tcp'),
            'Port' => $this->strToPort($rule['Protocol'] ?? 'tcp', $rule['Port'] ?? ''),
            'Action' => ($rule['Action'] ?? 'accept') == 'drop' ? 'DROP' : 'ACCEPT',
        ];
        if (isset($rule['PolicyIndex']) && $rule['PolicyIndex'] !== null && $rule['PolicyIndex'] !== '') {
            $policy['PolicyIndex'] = intval($rule['PolicyIndex']);
        }
        if (!empty($rule['Cidr'])) {
            $policy['CidrBlock'] = $rule['Cidr'];
        } elseif (!empty($rule['GroupId'])) {
            $policy['SecurityGroupId'] = $rule['GroupId'];
        }
        if (!empty($rule['Description'])) {
            $policy['PolicyDescription'] = $rule['Description'];
        }
        $set = $direction == 'ingress' ? ['Ingress' => [$policy]] : ['Egress' => [$policy]];
        $data = $this->request('DeleteSecurityGroupPolicies', ['SecurityGroupId' => $groupId, 'SecurityGroupPolicySet' => $set], $region);
        return $data !== false;
    }

    public function createSecurityGroup($region, $name, $description = '')
    {
        $param = ['GroupName' => $name];
        if ($description !== '') {
            $param['GroupDescription'] = $description;
        }
        $data = $this->request('CreateSecurityGroup', $param, $region);
        if ($data && isset($data['SecurityGroup']['SecurityGroupId'])) {
            return $data['SecurityGroup']['SecurityGroupId'];
        }
        return false;
    }

    public function deleteSecurityGroup($region, $groupId)
    {
        $data = $this->request('DeleteSecurityGroup', ['SecurityGroupId' => $groupId], $region);
        return $data !== false;
    }

    private function strToPort($protocol, $port)
    {
        $protocol = strtolower($protocol);
        if ($protocol == 'all' || $protocol == 'icmp' || $protocol == 'icmpv6' || $protocol == 'gre') {
            return 'ALL';
        }
        $port = trim((string)$port);
        if ($port === '' || strtolower($port) == 'all') {
            return 'ALL';
        }
        if (preg_match('/^(\d+)\s*-\s*(\d+)$/', $port, $m)) {
            return $m[1] . '-' . $m[2];
        }
        if (preg_match('/^(\d+)\s*\/\s*(\d+)$/', $port, $m)) {
            return $m[1] == $m[2] ? $m[1] : $m[1] . '-' . $m[2];
        }
        if (preg_match('/^\d+$/', $port)) {
            return $port;
        }
        return 'ALL';
    }

    private function portToStr($port)
    {
        if ($port === '' || $port === null || strtoupper($port) == 'ALL') {
            return '';
        }
        return $port;
    }
}
