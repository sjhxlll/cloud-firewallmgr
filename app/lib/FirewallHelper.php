<?php

namespace app\lib;

use think\facade\Db;

/**
 * 聚合防火墙（云安全组）管理
 * 通过 AccessKey/SecretKey 调用各家云厂商 API，免去网页登录，直接增删安全组规则。
 */
class FirewallHelper
{
    public static $firewall_config = [
        'aliyun' => [
            'name' => '阿里云',
            'icon' => 'aliyun.png',
            'note' => '使用 AccessKey 管理 ECS 安全组（防火墙）。请为 RAM 用户授予 ecs 相关权限。',
            'config' => [
                'AccessKeyId' => [
                    'name' => 'AccessKeyId',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'AccessKeySecret' => [
                    'name' => 'AccessKeySecret',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'proxy' => [
                    'name' => '使用代理服务器',
                    'type' => 'radio',
                    'options' => [
                        '0' => '否',
                        '1' => '是',
                    ],
                    'value' => '0'
                ],
            ],
            'action' => true,    // 是否支持 允许/拒绝 策略
            'priority' => true,  // 是否支持优先级
            'create' => true,    // 是否支持新建安全组
            'cidr' => true,      // 是否支持网段(IP/CIDR)规则
        ],
        'tencent' => [
            'name' => '腾讯云',
            'icon' => 'dnspod.ico',
            'note' => '使用 SecretId/SecretKey 管理 VPC 安全组（防火墙）。请为子用户授予 vpc 相关权限。',
            'config' => [
                'SecretId' => [
                    'name' => 'SecretId',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'SecretKey' => [
                    'name' => 'SecretKey',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'proxy' => [
                    'name' => '使用代理服务器',
                    'type' => 'radio',
                    'options' => [
                        '0' => '否',
                        '1' => '是',
                    ],
                    'value' => '0'
                ],
            ],
            'action' => true,
            'priority' => false,
            'create' => true,
            'cidr' => true,
        ],
        'huawei' => [
            'name' => '华为云',
            'icon' => 'huawei.ico',
            'note' => '使用 AccessKey 管理 VPC 安全组（防火墙）。需填写项目ID，可在「控制台 - 我的凭证」中查看。',
            'config' => [
                'AccessKeyId' => [
                    'name' => 'AccessKeyId',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'SecretAccessKey' => [
                    'name' => 'SecretAccessKey',
                    'type' => 'input',
                    'placeholder' => '',
                    'required' => true,
                ],
                'project_id' => [
                    'name' => '项目ID(project_id)',
                    'type' => 'input',
                    'placeholder' => '例如：0a1b2c3d4e5f6789a0b1c2d3e4f5678',
                    'required' => true,
                ],
                'proxy' => [
                    'name' => '使用代理服务器',
                    'type' => 'radio',
                    'options' => [
                        '0' => '否',
                        '1' => '是',
                    ],
                    'value' => '0'
                ],
            ],
            'action' => false,   // 华为云安全组规则仅允许放行，不支持 deny
            'priority' => false,
            'create' => true,
            'cidr' => true,
        ],
    ];

    /**
     * 静态地域列表（地域 ID => 显示名称）
     * 用于前端下拉选择，避免每次调用地域查询接口。
     */
    public static $region_list = [
        'aliyun' => [
            'cn-hangzhou' => '华东1（杭州）',
            'cn-shanghai' => '华东2（上海）',
            'cn-nanjing' => '华东5（南京）',
            'cn-beijing' => '华北2（北京）',
            'cn-zhangjiakou' => '华北3（张家口）',
            'cn-huhehaote' => '华北5（呼和浩特）',
            'cn-wulanchabu' => '华北6（乌兰察布）',
            'cn-shenzhen' => '华南1（深圳）',
            'cn-guangzhou' => '华南2（广州）',
            'cn-chengdu' => '西南1（成都）',
            'cn-hongkong' => '中国（香港）',
            'ap-southeast-1' => '新加坡',
            'ap-southeast-2' => '澳大利亚（悉尼）',
            'ap-southeast-3' => '马来西亚（吉隆坡）',
            'ap-southeast-5' => '印度尼西亚（雅加达）',
            'ap-northeast-1' => '日本（东京）',
            'ap-south-1' => '印度（孟买）',
            'eu-central-1' => '德国（法兰克福）',
            'eu-west-1' => '英国（伦敦）',
            'us-west-1' => '美国（硅谷）',
            'us-east-1' => '美国（弗吉尼亚）',
            'me-east-1' => '阿联酋（迪拜）',
        ],
        'tencent' => [
            'ap-guangzhou' => '华南地区（广州）',
            'ap-shanghai' => '华东地区（上海）',
            'ap-nanjing' => '华东地区（南京）',
            'ap-beijing' => '华北地区（北京）',
            'ap-tianjin' => '华北地区（天津）',
            'ap-chengdu' => '西南地区（成都）',
            'ap-chongqing' => '西南地区（重庆）',
            'ap-hongkong' => '港澳台地区（香港）',
            'ap-taipei' => '港澳台地区（台北）',
            'ap-singapore' => '亚太东南（新加坡）',
            'ap-bangkok' => '亚太东南（曼谷）',
            'ap-jakarta' => '亚太东南（雅加达）',
            'ap-tokyo' => '亚太东北（东京）',
            'ap-seoul' => '亚太东北（首尔）',
            'ap-mumbai' => '亚太南部（孟买）',
            'na-siliconvalley' => '美国西部（硅谷）',
            'na-ashburn' => '美国东部（弗吉尼亚）',
            'na-toronto' => '北美地区（多伦多）',
            'eu-frankfurt' => '欧洲地区（法兰克福）',
            'eu-moscow' => '欧洲地区（莫斯科）',
            'sa-saopaulo' => '南美地区（圣保罗）',
        ],
        'huawei' => [
            'cn-north-1' => '华北-北京一',
            'cn-north-2' => '华北-北京二',
            'cn-north-4' => '华北-北京四',
            'cn-east-2' => '华东-上海二',
            'cn-east-3' => '华东-上海一',
            'cn-south-1' => '华南-广州',
            'cn-south-2' => '华南-深圳',
            'cn-southwest-2' => '西南-贵阳一',
            'ap-southeast-1' => '中国-香港',
            'ap-southeast-2' => '亚太-曼谷',
            'ap-southeast-3' => '亚太-新加坡',
            'ap-southeast-4' => '亚太-雅加达',
            'af-south-1' => '非洲-约翰内斯堡',
            'la-north-2' => '拉美-墨西哥城一',
            'sa-brazil-1' => '拉美-圣保罗一',
            'tr-west-1' => '土耳其-伊斯坦布尔',
            'me-east-1' => '中东-阿布扎比',
            'ru-northwest-2' => '俄罗斯-莫斯科二',
        ],
    ];

    public static function getList()
    {
        return self::$firewall_config;
    }

    public static function getRegionList($type)
    {
        return self::$region_list[$type] ?? [];
    }

    /**
     * @return FirewallInterface|bool
     */
    public static function getModel($aid)
    {
        $account = Db::name('firewall_account')->where('id', $aid)->find();
        if (!$account) return false;
        $type = $account['type'];
        $class = "\\app\\lib\\firewall\\{$type}";
        if (class_exists($class)) {
            $config = json_decode($account['config'] ?? '', true);
            if (!is_array($config)) $config = [];
            return new $class($config);
        }
        return false;
    }
}
