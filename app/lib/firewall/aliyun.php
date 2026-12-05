<?php

namespace app\lib\firewall;

use app\lib\FirewallInterface;
use app\lib\client\Aliyun as AliyunClient;
use Exception;

class aliyun implements FirewallInterface
{
    private $AccessKeyId;
    private $AccessKeySecret;
    private $Endpoint = 'ecs.aliyuncs.com';
    private $Version = '2014-05-26';
    private $error;
    private AliyunClient $client;

    public function __construct($config)
    {
        $this->AccessKeyId = $config['AccessKeyId'];
        $this->AccessKeySecret = $config['AccessKeySecret'];
        $proxy = isset($config['proxy']) && $config['proxy'] == 1;
        $this->client = new AliyunClient($this->AccessKeyId, $this->AccessKeySecret, $this->Endpoint, $this->Version, $proxy);
    }

    public function getError()
    {
        return $this->error;
    }

    private function request($param)
    {
        try {
            return $this->client->request($param);
        } catch (Exception $e) {
            $this->error = $e->getMessage();
            return false;
        }
    }

    public function check()
    {
        $data = $this->request(['Action' => 'DescribeRegions']);
        return $data !== false && isset($data['Regions']);
    }

    public function getSecurityGroupList($region, $pageNumber = 1, $pageSize = 20, $keyword = null)
    {
        $param = ['Action' => 'DescribeSecurityGroups', 'RegionId' => $region, 'PageNumber' => 1, 'PageSize' => 100];
        if ($keyword !== null && $keyword !== '') {
            $param['SecurityGroupName'] = $keyword;
        }
        $data = $this->request($param);
        if ($data === false) return false;
        $list = [];
        foreach ($data['SecurityGroups']['SecurityGroup'] ?? [] as $row) {
            $list[] = [
                'GroupId' => $row['SecurityGroupId'],
                'Name' => $row['SecurityGroupName'],
                'Description' => $row['Description'] ?? '',
                'VpcId' => $row['VpcId'] ?? '',
                'Type' => $row['SecurityGroupType'] ?? '',
                'InstanceCount' => isset($row['AvailableInstanceAmount']) ? $row['AvailableInstanceAmount'] : null,
                'CreateTime' => $row['CreationTime'] ?? '',
            ];
        }
        return ['total' => count($list), 'list' => $list];
    }

    public function getRuleList($region, $groupId)
    {
        $param = ['Action' => 'DescribeSecurityGroupAttribute', 'RegionId' => $region, 'SecurityGroupId' => $groupId, 'Direction' => 'all'];
        $data = $this->request($param);
        if ($data === false) return false;
        $list = [];
        foreach ($data['Permissions']['Permission'] ?? [] as $row) {
            $direction = strtolower($row['Direction'] ?? 'ingress');
            if ($direction == 'all') $direction = 'ingress';
            $protocol = strtolower($row['IpProtocol'] ?? 'all');
            $list[] = [
                'RuleId' => null,
                'Direction' => $direction,
                'Protocol' => $protocol,
                'Port' => $this->portToStr($row['PortRange'] ?? ''),
                'Cidr' => $direction == 'egress' ? ($row['DestCidrIp'] ?? '') : ($row['SourceCidrIp'] ?? ''),
                'GroupId' => $direction == 'egress' ? ($row['DestGroupId'] ?? '') : ($row['SourceGroupId'] ?? ''),
                'GroupName' => $direction == 'egress' ? '' : ($row['SourceGroupName'] ?? ''),
                'Action' => strtolower($row['Policy'] ?? 'accept') == 'drop' ? 'drop' : 'accept',
                'Priority' => isset($row['Priority']) ? intval($row['Priority']) : 1,
                'Description' => $row['Description'] ?? '',
                'CreateTime' => $row['CreateTime'] ?? '',
            ];
        }
        return $list;
    }

    public function addRule($region, $groupId, $rule)
    {
        $direction = $rule['Direction'] ?? 'ingress';
        $action = $direction == 'egress' ? 'AuthorizeSecurityGroupEgress' : 'AuthorizeSecurityGroup';
        $param = [
            'Action' => $action,
            'RegionId' => $region,
            'SecurityGroupId' => $groupId,
            'IpProtocol' => strtoupper($rule['Protocol'] ?? 'tcp'),
            'PortRange' => $this->strToPortRange($rule['Protocol'] ?? 'tcp', $rule['Port'] ?? ''),
            'NicType' => 'intranet',
            'Policy' => ($rule['Action'] ?? 'accept') == 'drop' ? 'drop' : 'accept',
            'Priority' => intval($rule['Priority'] ?? 1),
        ];
        if (!empty($rule['Cidr'])) {
            $param[$direction == 'egress' ? 'DestCidrIp' : 'SourceCidrIp'] = $rule['Cidr'];
        } elseif (!empty($rule['GroupId'])) {
            $param[$direction == 'egress' ? 'DestGroupId' : 'SourceGroupId'] = $rule['GroupId'];
        }
        if (!empty($rule['Description'])) {
            $param['Description'] = $rule['Description'];
        }
        $data = $this->request($param);
        return $data !== false;
    }

    public function deleteRule($region, $groupId, $rule)
    {
        $direction = $rule['Direction'] ?? 'ingress';
        $action = $direction == 'egress' ? 'RevokeSecurityGroupEgress' : 'RevokeSecurityGroup';
        $param = [
            'Action' => $action,
            'RegionId' => $region,
            'SecurityGroupId' => $groupId,
            'IpProtocol' => strtoupper($rule['Protocol'] ?? 'tcp'),
            'PortRange' => $this->strToPortRange($rule['Protocol'] ?? 'tcp', $rule['Port'] ?? ''),
            'NicType' => 'intranet',
            'Policy' => ($rule['Action'] ?? 'accept') == 'drop' ? 'drop' : 'accept',
            'Priority' => intval($rule['Priority'] ?? 1),
        ];
        if (!empty($rule['Cidr'])) {
            $param[$direction == 'egress' ? 'DestCidrIp' : 'SourceCidrIp'] = $rule['Cidr'];
        } elseif (!empty($rule['GroupId'])) {
            $param[$direction == 'egress' ? 'DestGroupId' : 'SourceGroupId'] = $rule['GroupId'];
        }
        $data = $this->request($param);
        return $data !== false;
    }

    public function createSecurityGroup($region, $name, $description = '')
    {
        $param = ['Action' => 'CreateSecurityGroup', 'RegionId' => $region, 'SecurityGroupName' => $name, 'Description' => $description];
        $data = $this->request($param);
        if ($data && isset($data['SecurityGroupId'])) {
            return $data['SecurityGroupId'];
        }
        return false;
    }

    public function deleteSecurityGroup($region, $groupId)
    {
        $param = ['Action' => 'DeleteSecurityGroup', 'RegionId' => $region, 'SecurityGroupId' => $groupId];
        $data = $this->request($param);
        return $data !== false;
    }

    private function strToPortRange($protocol, $port)
    {
        $protocol = strtolower($protocol);
        if ($protocol == 'all' || $protocol == 'icmp' || $protocol == 'icmpv6' || $protocol == 'gre') {
            return '-1/-1';
        }
        $port = trim((string)$port);
        if ($port === '' || strtolower($port) == 'all') {
            return '-1/-1';
        }
        // 支持 "22"、"22-80"、"1-65535"
        if (preg_match('/^(\d+)\s*-\s*(\d+)$/', $port, $m)) {
            return $m[1] . '/' . $m[2];
        }
        if (preg_match('/^(\d+)\s*\/\s*(\d+)$/', $port, $m)) {
            return $m[1] . '/' . $m[2];
        }
        if (preg_match('/^\d+$/', $port)) {
            return $port . '/' . $port;
        }
        return '-1/-1';
    }

    private function portToStr($portRange)
    {
        if ($portRange === '' || $portRange === null || $portRange == '-1/-1') {
            return '';
        }
        if (preg_match('/^(\d+)\/(\d+)$/', $portRange, $m)) {
            return $m[1] == $m[2] ? $m[1] : $m[1] . '-' . $m[2];
        }
        return $portRange;
    }
}
