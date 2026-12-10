<?php

namespace app\controller;

use app\BaseController;
use app\lib\FirewallHelper;
use think\facade\Db;
use think\facade\View;

class Firewall extends BaseController
{
    // ============ 云账户管理 ============

    public function faccount()
    {
        if (!checkPermission(2)) return $this->alert('error', '无权限');
        return view('account');
    }

    public function faccount_data()
    {
        if (!checkPermission(2)) return json(['total' => 0, 'rows' => []]);
        $kw = $this->request->post('kw', null, 'trim');
        $offset = input('post.offset/d');
        $limit = input('post.limit/d');

        $select = Db::name('firewall_account');
        if (!empty($kw)) {
            $select->whereLike('name|remark', '%' . $kw . '%');
        }
        $total = $select->count();
        $rows = $select->order('id', 'desc')->limit($offset, $limit)->select();

        $list = [];
        foreach ($rows as $row) {
            if (!empty($row['type']) && isset(FirewallHelper::$firewall_config[$row['type']])) {
                $row['typename'] = FirewallHelper::$firewall_config[$row['type']]['name'];
                $row['icon'] = FirewallHelper::$firewall_config[$row['type']]['icon'];
            } else {
                $row['typename'] = $row['type'] ?: '未知';
                $row['icon'] = '';
            }
            $list[] = $row;
        }
        return json(['total' => $total, 'rows' => $list]);
    }

    public function faccount_add()
    {
        if (!checkPermission(2)) return $this->alert('error', '无权限');
        $action = input('param.action');
        $account = null;
        if ($action == 'edit') {
            $id = input('get.id/d');
            $account = Db::name('firewall_account')->where('id', $id)->find();
            if (empty($account)) return $this->alert('error', '云账户不存在');
        }
        View::assign('info', $account);
        View::assign('typeList', FirewallHelper::getList());
        View::assign('action', $action);
        return View::fetch('account_add');
    }

    public function faccount_op()
    {
        if (!checkPermission(2)) return $this->alert('error', '无权限');
        $action = input('param.action');
        if ($action == 'add') {
            $type = input('post.type');
            $name = input('post.name', null, 'trim');
            $config = input('post.config', null, 'trim');
            $remark = input('post.remark', null, 'trim');
            if (empty($type) || empty($name) || empty($config)) return json(['code' => -1, 'msg' => '必填参数不能为空']);
            if (Db::name('firewall_account')->where('type', $type)->where('name', $name)->find()) {
                return json(['code' => -1, 'msg' => '云账户已存在']);
            }
            Db::startTrans();
            $id = Db::name('firewall_account')->insertGetId([
                'type' => $type,
                'name' => $name,
                'config' => $config,
                'remark' => $remark,
                'addtime' => date('Y-m-d H:i:s'),
            ]);
            $model = FirewallHelper::getModel($id);
            if ($model) {
                if ($model->check()) {
                    Db::commit();
                    return json(['code' => 0, 'msg' => '添加云账户成功！']);
                }
                Db::rollback();
                return json(['code' => -1, 'msg' => '验证云账户失败，' . $model->getError()]);
            }
            Db::rollback();
            return json(['code' => -1, 'msg' => '防火墙模块(' . $type . ')不存在']);
        } elseif ($action == 'edit') {
            $id = input('post.id/d');
            $row = Db::name('firewall_account')->where('id', $id)->find();
            if (!$row) return json(['code' => -1, 'msg' => '云账户不存在']);
            $type = input('post.type');
            $name = input('post.name', null, 'trim');
            $config = input('post.config', null, 'trim');
            $remark = input('post.remark', null, 'trim');
            if (empty($type) || empty($name) || empty($config)) return json(['code' => -1, 'msg' => '必填参数不能为空']);
            if (Db::name('firewall_account')->where('type', $type)->where('name', $name)->where('id', '<>', $id)->find()) {
                return json(['code' => -1, 'msg' => '云账户已存在']);
            }
            Db::startTrans();
            Db::name('firewall_account')->where('id', $id)->update([
                'type' => $type,
                'name' => $name,
                'config' => $config,
                'remark' => $remark,
            ]);
            $model = FirewallHelper::getModel($id);
            if ($model) {
                if ($model->check()) {
                    Db::commit();
                    return json(['code' => 0, 'msg' => '修改云账户成功！']);
                }
                Db::rollback();
                return json(['code' => -1, 'msg' => '验证云账户失败，' . $model->getError()]);
            }
            Db::rollback();
            return json(['code' => -1, 'msg' => '防火墙模块(' . $type . ')不存在']);
        } elseif ($action == 'del') {
            $id = input('post.id/d');
            Db::name('firewall_account')->where('id', $id)->delete();
            return json(['code' => 0]);
        }
        return json(['code' => -3]);
    }

    // ============ 安全组管理 ============

    public function fgroup()
    {
        if (!checkPermission(2)) return $this->alert('error', '无权限');
        $accounts = [];
        foreach (Db::name('firewall_account')->order('id', 'desc')->select() as $row) {
            if (empty($row['type']) || !isset(FirewallHelper::$firewall_config[$row['type']])) continue;
            $name = $row['id'] . '_' . FirewallHelper::$firewall_config[$row['type']]['name'];
            if (!empty($row['remark'])) {
                $name .= '（' . $row['remark'] . '）';
            }
            $accounts[] = ['id' => $row['id'], 'name' => $name, 'type' => $row['type'], 'create' => FirewallHelper::$firewall_config[$row['type']]['create']];
        }
        View::assign('accounts', $accounts);
        View::assign('regions', FirewallHelper::$region_list);
        View::assign('aid', input('get.aid/d', 0));
        return view('group');
    }

    public function fgroup_data()
    {
        if (!checkPermission(2)) return json(['total' => 0, 'rows' => []]);
        $aid = input('post.aid/d');
        $region = input('post.region', null, 'trim');
        $kw = input('post.kw', null, 'trim');
        $offset = input('post.offset/d');
        $limit = input('post.limit/d');
        if (!$aid || !$region) return json(['total' => 0, 'rows' => []]);
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['total' => 0, 'rows' => []]);
        $result = $model->getSecurityGroupList($region, 1, 100, $kw);
        if ($result === false) {
            return json(['total' => 0, 'rows' => [], 'error' => $model->getError()]);
        }
        $rows = $limit > 0 ? array_slice($result['list'], $offset, $limit) : $result['list'];
        return json(['total' => $result['total'], 'rows' => $rows]);
    }

    public function frule()
    {
        if (!checkPermission(2)) return $this->alert('error', '无权限');
        $aid = input('param.aid/d');
        $region = input('param.region', null, 'trim');
        $groupid = input('param.groupid', null, 'trim');
        $groupname = input('param.groupname', '', 'trim');
        if (!$aid || !$region || !$groupid) return $this->alert('error', '参数错误');
        $account = Db::name('firewall_account')->where('id', $aid)->find();
        if (!$account) return $this->alert('error', '云账户不存在');
        $meta = FirewallHelper::$firewall_config[$account['type']] ?? [];
        View::assign('aid', $aid);
        View::assign('region', $region);
        View::assign('groupid', $groupid);
        View::assign('groupname', $groupname);
        View::assign('type', $account['type']);
        View::assign('meta', $meta);
        return view('rule');
    }

    public function frule_data()
    {
        if (!checkPermission(2)) return json(['total' => 0, 'rows' => []]);
        $aid = input('param.aid/d');
        $region = input('param.region', null, 'trim');
        $groupid = input('param.groupid', null, 'trim');
        $offset = input('param.offset/d');
        $limit = input('param.limit/d');
        if (!$aid || !$region || !$groupid) return json(['total' => 0, 'rows' => []]);
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['total' => 0, 'rows' => []]);
        $list = $model->getRuleList($region, $groupid);
        if ($list === false) {
            return json(['total' => 0, 'rows' => [], 'error' => $model->getError()]);
        }
        $rows = $limit > 0 ? array_slice($list, $offset, $limit) : $list;
        return json(['total' => count($list), 'rows' => $rows]);
    }

    public function frule_add()
    {
        if (!checkPermission(2)) return json(['code' => -1, 'msg' => '无权限']);
        $aid = input('post.aid/d');
        $region = input('post.region', null, 'trim');
        $groupid = input('post.groupid', null, 'trim');
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['code' => -1, 'msg' => '云账户不存在']);
        $rule = [
            'Direction' => input('post.direction', 'ingress', 'trim') == 'egress' ? 'egress' : 'ingress',
            'Protocol' => input('post.protocol', 'tcp', 'trim'),
            'Port' => input('post.port', '', 'trim'),
            'Cidr' => input('post.cidr', '', 'trim'),
            'GroupId' => input('post.groupid2', '', 'trim'),
            'Action' => input('post.action', 'accept', 'trim'),
            'Priority' => input('post.priority/d', 1),
            'Description' => input('post.description', '', 'trim'),
        ];
        if (empty($rule['Cidr']) && empty($rule['GroupId'])) {
            return json(['code' => -1, 'msg' => '请填写源/目标网段或安全组']);
        }
        $result = $model->addRule($region, $groupid, $rule);
        if ($result) {
            return json(['code' => 0, 'msg' => '添加规则成功！']);
        }
        return json(['code' => -1, 'msg' => '添加规则失败，' . $model->getError()]);
    }

    public function frule_delete()
    {
        if (!checkPermission(2)) return json(['code' => -1, 'msg' => '无权限']);
        $aid = input('post.aid/d');
        $region = input('post.region', null, 'trim');
        $groupid = input('post.groupid', null, 'trim');
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['code' => -1, 'msg' => '云账户不存在']);
        $rule = [
            'RuleId' => input('post.ruleid', null, 'trim'),
            'Direction' => input('post.direction', 'ingress', 'trim') == 'egress' ? 'egress' : 'ingress',
            'Protocol' => input('post.protocol', 'tcp', 'trim'),
            'Port' => input('post.port', '', 'trim'),
            'Cidr' => input('post.cidr', '', 'trim'),
            'GroupId' => input('post.groupid2', '', 'trim'),
            'Action' => input('post.action', 'accept', 'trim'),
            'Priority' => input('post.priority/d', 1),
            'PolicyIndex' => input('post.policyindex', null, 'trim'),
        ];
        $result = $model->deleteRule($region, $groupid, $rule);
        if ($result) {
            return json(['code' => 0, 'msg' => '删除规则成功！']);
        }
        return json(['code' => -1, 'msg' => '删除规则失败，' . $model->getError()]);
    }

    public function fgroup_create()
    {
        if (!checkPermission(2)) return json(['code' => -1, 'msg' => '无权限']);
        $aid = input('post.aid/d');
        $region = input('post.region', null, 'trim');
        $name = input('post.name', null, 'trim');
        $description = input('post.description', '', 'trim');
        if (empty($name)) return json(['code' => -1, 'msg' => '请填写安全组名称']);
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['code' => -1, 'msg' => '云账户不存在']);
        $result = $model->createSecurityGroup($region, $name, $description);
        if ($result) {
            return json(['code' => 0, 'msg' => '创建安全组成功！']);
        }
        return json(['code' => -1, 'msg' => '创建安全组失败，' . $model->getError()]);
    }

    public function fgroup_delete()
    {
        if (!checkPermission(2)) return json(['code' => -1, 'msg' => '无权限']);
        $aid = input('post.aid/d');
        $region = input('post.region', null, 'trim');
        $groupid = input('post.groupid', null, 'trim');
        $model = FirewallHelper::getModel($aid);
        if (!$model) return json(['code' => -1, 'msg' => '云账户不存在']);
        $result = $model->deleteSecurityGroup($region, $groupid);
        if ($result) {
            return json(['code' => 0, 'msg' => '删除安全组成功！']);
        }
        return json(['code' => -1, 'msg' => '删除安全组失败，' . $model->getError()]);
    }

    // 返回指定账户类型的地域列表
    public function fregion()
    {
        if (!checkPermission(2)) return json(['code' => -1, 'msg' => '无权限']);
        $aid = input('get.aid/d');
        $account = Db::name('firewall_account')->where('id', $aid)->find();
        if (!$account) return json(['code' => -1, 'msg' => '云账户不存在']);
        return json(['code' => 0, 'regions' => FirewallHelper::getRegionList($account['type'])]);
    }
}
