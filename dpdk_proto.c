#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ether.h>

#include <rte_malloc.h>
#include <rte_timer.h>
#include <rte_log.h>
#include <rte_kni.h>

#include <stdio.h>
#include <math.h>
#include <arpa/inet.h>

// 各种功能开关宏定义
#define ENABLE_SEND		1  // 启用数据包发送功能
#define ENABLE_ARP		1  // 启用ARP协议处理
#define ENABLE_ICMP		1  // 启用ICMP协议处理
#define ENABLE_ARP_REPLY	1  // 启用ARP回复功能
#define ENABLE_DEBUG		1  // 启用调试功能
#define ENABLE_TIMER		1  // 启用定时器功能
#define ENABLE_RINGBUFFER	1  // 启用环形缓冲区
#define ENABLE_MULTHREAD	1  // 启用多线程处理
#define ENABLE_UDP_APP		1  // 启用UDP应用层
#define ENABLE_TCP_APP		1  // 启用TCP应用层
#define ENABLE_KNI_APP			1  // 启用KNI(内核网络接口)应用
#define ENABLE_DDOS_DETECT		1  // 启用DDoS攻击检测
#define ENABLE_SINGLE_EPOLL			1  // 启用单个epoll实例

#define NUM_MBUFS (4096-1)  // 内存池中MBUF的数量
#define BURST_SIZE	32  // 突发处理的数据包数量
#define RING_SIZE	1024  // 环形缓冲区大小
#define MAX_PACKET_SIZE		2048  // 最大包大小
#define TIMER_RESOLUTION_CYCLES 120000000000ULL // 10ms * 1000 = 10s * 6  定时器分辨率周期

// 如果启用单个epoll实例
#if ENABLE_SINGLE_EPOLL

#include <sys/queue.h>
#include "nty_tree.h"  // 包含红黑树头文件

// epoll事件枚举
enum EPOLL_EVENTS {
	EPOLLNONE 	= 0x0000,  // 无事件
	EPOLLIN 	= 0x0001,  // 可读事件
	EPOLLPRI	= 0x0002,  // 带外数据事件
	EPOLLOUT	= 0x0004,  // 可写事件
	EPOLLRDNORM = 0x0040,  // 普通读事件
	EPOLLRDBAND = 0x0080,  // 优先级读事件
	EPOLLWRNORM = 0x0100,  // 普通写事件
	EPOLLWRBAND = 0x0200,  // 优先级写事件
	EPOLLMSG	= 0x0400,  // 消息可用事件
	EPOLLERR	= 0x0008,  // 错误事件
	EPOLLHUP 	= 0x0010,  // 连接挂起事件
	EPOLLRDHUP 	= 0x2000,  // 对端关闭事件
	EPOLLONESHOT = (1 << 30),  // 一次性事件
	EPOLLET 	= (1 << 31)  // 边缘触发模式
};

#define EPOLL_CTL_ADD	1  // 添加监听描述符
#define EPOLL_CTL_DEL	2  // 删除监听描述符
#define EPOLL_CTL_MOD	3  // 修改监听描述符

// epoll数据联合体
typedef union epoll_data {
	void *ptr;  // 指针类型
	int fd;  // 文件描述符类型
	uint32_t u32;  // 32位无符号整型
	uint64_t u64;  // 64位无符号整型
} epoll_data_t;

// epoll事件结构体
struct epoll_event {
	uint32_t events;  // 事件类型
	epoll_data_t data;  // 关联数据
};

// epoll项结构体
struct epitem {
	RB_ENTRY(epitem) rbn;  // 红黑树入口
	LIST_ENTRY(epitem) rdlink;  // 就绪链表入口
	int rdy; // 是否存在于就绪列表中
	int sockfd;  // socket文件描述符
	struct epoll_event event;  // 监听的事件
};

// 比较两个epitem的sockfd值
static int sockfd_cmp(struct epitem *ep1, struct epitem *ep2) {
	if (ep1->sockfd < ep2->sockfd) return -1;
	else if (ep1->sockfd == ep2->sockfd) return 0;
	return 1;
}

// 定义红黑树头部和生成静态函数
RB_HEAD(_epoll_rb_socket, epitem);
RB_GENERATE_STATIC(_epoll_rb_socket, epitem, rbn, sockfd_cmp);

typedef struct _epoll_rb_socket ep_rb_tree;

// epoll实例结构体
struct eventpoll {
	int fd;  // epoll文件描述符

	ep_rb_tree rbr;  // 红黑树根节点
	int rbcnt;  // 红黑树计数
	
	LIST_HEAD( ,epitem) rdlist;  // 就绪列表
	int rdnum;  // 就绪数量

	int waiting;  // 等待状态

	pthread_mutex_t mtx; // 红黑树更新互斥锁
	pthread_spinlock_t lock; // 就绪列表更新自旋锁
	
	pthread_cond_t cond; // 等待事件条件变量
	pthread_mutex_t cdmtx; // 条件变量互斥锁
	
};

// epoll事件回调函数声明
int epoll_event_callback(struct eventpoll *ep, int sockid, uint32_t event);
int nepoll_create(int size);  // 创建epoll实例
int nepoll_ctl(int epfd, int op, int sockid, struct epoll_event *event);  // 控制epoll
int nepoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);  // 等待事件

#endif

// 如果启用ARP功能
#if ENABLE_ARP

#define ARP_ENTRY_STATUS_DYNAMIC	0  // 动态ARP条目
#define ARP_ENTRY_STATUS_STATIC		1  // 静态ARP条目

// 双向链表添加元素宏定义
#define LL_ADD(item, list) do {		\
	item->prev = NULL;				\
	item->next = list;				\
	if (list != NULL) list->prev = item; \
	list = item;					\
} while(0)

// 双向链表移除元素宏定义
#define LL_REMOVE(item, list) do {		\
	if (item->prev != NULL) item->prev->next = item->next;	\
	if (item->next != NULL) item->next->prev = item->prev;	\
	if (list == item) list = item->next;	\
	item->prev = item->next = NULL;			\
} while(0)

// ARP条目结构体
struct arp_entry {
	uint32_t ip;  // IP地址
	uint8_t hwaddr[RTE_ETHER_ADDR_LEN];  // MAC地址

	uint8_t type;  // 条目类型
	// 

	struct arp_entry *next;  // 下一个条目指针
	struct arp_entry *prev;  // 上一个条目指针
	
};

// ARP表结构体
struct arp_table {
	struct arp_entry *entries;  // ARP条目链表
	int count;  // 条目计数

	pthread_spinlock_t spinlock;  // 自旋锁
};

static struct  arp_table *arpt = NULL;  // ARP表全局指针

// 获取ARP表实例
static struct  arp_table *arp_table_instance(void) {

	if (arpt == NULL) {

		arpt = rte_malloc("arp table", sizeof(struct  arp_table), 0);  // 分配ARP表内存
		if (arpt == NULL) {
			rte_exit(EXIT_FAILURE, "rte_malloc arp table failed\n");  // 分配失败则退出
		}
		memset(arpt, 0, sizeof(struct  arp_table));  // 清零分配的内存

		pthread_spin_init(&arpt->spinlock, PTHREAD_PROCESS_SHARED);  // 初始化自旋锁
	}

	return arpt;  // 返回ARP表指针

}

// 根据IP地址获取目标MAC地址
static uint8_t* ng_get_dst_macaddr(uint32_t dip) {

	struct arp_entry *iter;
	struct arp_table *table = arp_table_instance();  // 获取ARP表实例

	int count = table->count;
	
	// 遍历ARP表查找匹配的IP地址
	for (iter = table->entries; count-- != 0 && iter != NULL;iter = iter->next) {
		if (dip == iter->ip) {
			return iter->hwaddr;  // 返回匹配的MAC地址
		}
	}

	return NULL;  // 未找到返回NULL
}

// 插入ARP条目
static int ng_arp_entry_insert(uint32_t ip, uint8_t *mac) {

	struct arp_table *table = arp_table_instance();  // 获取ARP表实例

	uint8_t *hwaddr = ng_get_dst_macaddr(ip);  // 检查是否已存在
	if (hwaddr == NULL) {

		struct arp_entry *entry = rte_malloc("arp_entry",sizeof(struct arp_entry), 0);  // 分配新条目内存
		if (entry) {
			memset(entry, 0, sizeof(struct arp_entry));  // 清零分配的内存

			entry->ip = ip;  // 设置IP地址
			rte_memcpy(entry->hwaddr, mac, RTE_ETHER_ADDR_LEN);  // 复制MAC地址
			entry->type = 0;  // 设置条目类型为动态

			pthread_spin_lock(&table->spinlock);  // 加锁
			LL_ADD(entry, table->entries);  // 添加到链表
			table->count ++;  // 计数加一
			pthread_spin_unlock(&table->spinlock);  // 解锁
			
		}

		return 1; // 成功插入
	}

	return 0;  // 已存在该IP，无需插入
}

#endif

// 如果启用发送功能
#if ENABLE_SEND

#define MAKE_IPV4_ADDR(a, b, c, d) (a + (b<<8) + (c<<16) + (d<<24))  // IP地址构建宏

static uint32_t gLocalIp = MAKE_IPV4_ADDR(192, 168, 3, 100);  // 本地IP地址

static uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];  // 本地MAC地址

#endif

// 如果启用KNI应用
#if ENABLE_KNI_APP

struct rte_kni *global_kni = NULL;  // 全局KNI实例

#endif

// 如果启用ARP回复
#if ENABLE_ARP_REPLY

static uint8_t gDefaultArpMac[RTE_ETHER_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};  // 默认ARP广播MAC地址

#endif

// 如果启用环形缓冲区
#if ENABLE_RINGBUFFER

struct inout_ring {  // 输入输出环形缓冲区结构体
	struct rte_ring *in;  // 输入环
	struct rte_ring *out;  // 输出环
};

static struct inout_ring *rInst = NULL;  // 环形缓冲区实例

// 获取环形缓冲区实例
static struct inout_ring *ringInstance(void) {

	if (rInst == NULL) {

		rInst = rte_malloc("in/out ring", sizeof(struct inout_ring), 0);  // 分配环形缓冲区内存
		memset(rInst, 0, sizeof(struct inout_ring));  // 清零分配的内存
	}

	return rInst;  // 返回环形缓冲区指针
}

#endif

// 如果启用UDP应用
#if ENABLE_UDP_APP

static int udp_process(struct rte_mbuf *udpmbuf);  // UDP处理函数声明
static int udp_out(struct rte_mempool *mbuf_pool);  // UDP输出函数声明

#endif

// 如果启用TCP应用
#if ENABLE_TCP_APP

static int ng_tcp_process(struct rte_mbuf *tcpmbuf);  // TCP处理函数声明
static int ng_tcp_out(struct rte_mempool *mbuf_pool);  // TCP输出函数声明

#define TCP_OPTION_LENGTH	10  // TCP选项长度

#define TCP_MAX_SEQ		4294967295  // TCP最大序列号

#define TCP_INITIAL_WINDOW  14600  // TCP初始窗口大小

// TCP状态枚举
typedef enum _NG_TCP_STATUS {

	NG_TCP_STATUS_CLOSED = 0,  // 关闭状态
	NG_TCP_STATUS_LISTEN,  // 监听状态
	NG_TCP_STATUS_SYN_RCVD,  // 收到SYN状态
	NG_TCP_STATUS_SYN_SENT,  // 发送SYN状态
	NG_TCP_STATUS_ESTABLISHED,  // 已建立连接状态

	NG_TCP_STATUS_FIN_WAIT_1,  // FIN等待1状态
	NG_TCP_STATUS_FIN_WAIT_2,  // FIN等待2状态
	NG_TCP_STATUS_CLOSING,  // 关闭中状态
	NG_TCP_STATUS_TIME_WAIT,  // 时间等待状态

	NG_TCP_STATUS_CLOSE_WAIT,  // 关闭等待状态
	NG_TCP_STATUS_LAST_ACK  // 最后确认状态

} NG_TCP_STATUS;

// TCP流控制块结构体
struct ng_tcp_stream { // tcb control block

	int fd; // 文件描述符

	uint32_t dip;  // 目标IP
	uint8_t localmac[RTE_ETHER_ADDR_LEN];  // 本地MAC地址
	uint16_t dport;  // 目标端口
	
	uint8_t protocol;  // 协议类型
	
	uint16_t sport;  // 源端口
	uint32_t sip;  // 源IP

	uint32_t snd_nxt; // 发送下一个序列号
	uint32_t rcv_nxt; // 接收下一个确认号

	NG_TCP_STATUS status;  // TCP状态
#if 0
	union {

		struct {
			struct ng_tcp_stream *syn_set; // SYN集合
			struct ng_tcp_stream *accept_set; // 接受集合
		};
		
		struct {
			struct rte_ring *sndbuf;  // 发送缓冲区
			struct rte_ring *rcvbuf;  // 接收缓冲区
		};
	};
#else
	struct rte_ring *sndbuf;  // 发送缓冲区
	struct rte_ring *rcvbuf;  // 接收缓冲区
#endif
	struct ng_tcp_stream *prev;  // 前一个流指针
	struct ng_tcp_stream *next;  // 后一个流指针

	pthread_cond_t cond;  // 条件变量
	pthread_mutex_t mutex;  // 互斥锁

};

// TCP表结构体
struct ng_tcp_table {
	int count;  // 计数
	//struct ng_tcp_stream *listener_set;	// 监听集
#if ENABLE_SINGLE_EPOLL 
	struct eventpoll *ep; // 单个epoll实例
#endif
	struct ng_tcp_stream *tcb_set;  // TCB集合
};

// TCP分片结构体
struct ng_tcp_fragment { 

	uint16_t sport;  // 源端口
	uint16_t dport;  // 目标端口
	uint32_t seqnum;  // 序列号
	uint32_t acknum;  // 确认号
	uint8_t  hdrlen_off;  // 头部长度偏移
	uint8_t  tcp_flags;  // TCP标志位
	uint16_t windows;   // 窗口大小
	uint16_t cksum;     // 校验和
	uint16_t tcp_urp;   // 紧急指针

	int optlen;  // 选项长度
	uint32_t option[TCP_OPTION_LENGTH];  // 选项数组

	unsigned char *data;  // 数据指针
	uint32_t length;  // 数据长度

};

struct ng_tcp_table *tInst = NULL;  // TCP表实例

// 获取TCP表实例
static struct ng_tcp_table *tcpInstance(void) {

	if (tInst == NULL) {

		tInst = rte_malloc("ng_tcp_table", sizeof(struct ng_tcp_table), 0);  // 分配TCP表内存
		memset(tInst, 0, sizeof(struct ng_tcp_table));  // 清零分配的内存
		
	}
	return tInst;  // 返回TCP表指针
}

#endif

int gDpdkPortId = 0;  // DPDK端口ID

// 端口默认配置
static const struct rte_eth_conf port_conf_default = {
	.rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }  // 最大接收包长度
};

// 初始化端口
static void ng_init_port(struct rte_mempool *mbuf_pool) {

	uint16_t nb_sys_ports= rte_eth_dev_count_avail(); // 获取可用网卡数量
	if (nb_sys_ports == 0) {
		rte_exit(EXIT_FAILURE, "No Supported eth found\n");  // 没有找到支持的网卡则退出
	}

	struct rte_eth_dev_info dev_info;
	rte_eth_dev_info_get(gDpdkPortId, &dev_info); // 获取设备信息
	
	const int num_rx_queues = 1;  // 接收队列数量
	const int num_tx_queues = 1;  // 发送队列数量
	struct rte_eth_conf port_conf = port_conf_default;
	rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);  // 配置设备


	if (rte_eth_rx_queue_setup(gDpdkPortId, 0 , 1024, 
		rte_eth_dev_socket_id(gDpdkPortId),NULL, mbuf_pool) < 0) {

		rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");  // RX队列设置失败则退出

	}
	
#if ENABLE_SEND
	struct rte_eth_txconf txq_conf = dev_info.default_txconf;
	txq_conf.offloads = port_conf.rxmode.offloads;
	if (rte_eth_tx_queue_setup(gDpdkPortId, 0 , 1024, 
		rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0) {
		
		rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");  // TX队列设置失败则退出
		
	}
#endif

	if (rte_eth_dev_start(gDpdkPortId) < 0 ) {
		rte_exit(EXIT_FAILURE, "Could not start\n");  // 设备启动失败则退出
	}

#if ENABLE_KNI_APP
	rte_eth_promiscuous_enable(gDpdkPortId);  // 启用混杂模式
#endif
}

// 如果启用ARP
#if ENABLE_ARP

// 编码ARP数据包
static int ng_encode_arp_pkt(uint8_t *msg, uint16_t opcode, uint8_t *dst_mac, uint32_t sip, uint32_t dip) {

	// 1 ethhdr - 以太网头部
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
	rte_memcpy(eth->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置源MAC地址
	if (!strncmp((const char *)dst_mac, (const char *)gDefaultArpMac, RTE_ETHER_ADDR_LEN)) {
		uint8_t mac[RTE_ETHER_ADDR_LEN] = {0x0};
		rte_memcpy(eth->d_addr.addr_bytes, mac, RTE_ETHER_ADDR_LEN);  // 设置目的MAC为全0（请求）
	} else {
		rte_memcpy(eth->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);  // 设置目的MAC地址
	}
	eth->ether_type = htons(RTE_ETHER_TYPE_ARP);  // 设置以太网类型为ARP

	// 2 arp - ARP头部
	struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);
	arp->arp_hardware = htons(1);  // 硬件类型为以太网
	arp->arp_protocol = htons(RTE_ETHER_TYPE_IPV4);  // 协议类型为IPv4
	arp->arp_hlen = RTE_ETHER_ADDR_LEN;  // 硬件地址长度
	arp->arp_plen = sizeof(uint32_t);  // 协议地址长度
	arp->arp_opcode = htons(opcode);  // 操作码（请求或应答）

	rte_memcpy(arp->arp_data.arp_sha.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置发送方硬件地址
	rte_memcpy( arp->arp_data.arp_tha.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);  // 设置目标硬件地址

	arp->arp_data.arp_sip = sip;  // 设置发送方IP
	arp->arp_data.arp_tip = dip;  // 设置目标IP
	
	return 0;

}

// 发送ARP数据包
static struct rte_mbuf *ng_send_arp(struct rte_mempool *mbuf_pool, uint16_t opcode, uint8_t *dst_mac, uint32_t sip, uint32_t dip) {

	const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);  // 总长度

	struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);  // 从内存池分配MBUF
	if (!mbuf) {
		rte_exit(EXIT_FAILURE, "ng_send_arp rte_pktmbuf_alloc\n");  // 分配失败则退出
	}

	mbuf->pkt_len = total_length;  // 设置包长度
	mbuf->data_len = total_length;  // 设置数据长度

	uint8_t *pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t *);  // 获取MBUF数据指针
	ng_encode_arp_pkt(pkt_data, opcode, dst_mac, sip, dip);  // 编码ARP数据包

	return mbuf;  // 返回MBUF指针
}

#endif

// ICMP功能实现
#if 1 //ENABLE_ICMP

// 计算校验和
static uint16_t ng_checksum(uint16_t *addr, int count) {

	register long sum = 0;

	while (count > 1) {

		sum += *(unsigned short*)addr++;  // 累加16位数据
		count -= 2;  // 减少计数
	
	}

	if (count > 0) {
		sum += *(unsigned char *)addr;  // 处理奇数字节
	}

	while (sum >> 16) {  // 处理进位
		sum = (sum & 0xffff) + (sum >> 16);
	}

	return ~sum;  // 返回反码
}

// 编码ICMP数据包
static int ng_encode_icmp_pkt(uint8_t *msg, uint8_t *dst_mac,
		uint32_t sip, uint32_t dip, uint16_t id, uint16_t seqnb) {

	// 1 ether - 以太网头部
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
	rte_memcpy(eth->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置源MAC地址
	rte_memcpy(eth->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);  // 设置目的MAC地址
	eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);  // 设置以太网类型为IPv4

	// 2 ip - IP头部
	struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
	ip->version_ihl = 0x45;  // 版本和头部长度
	ip->type_of_service = 0;  // 服务类型
	ip->total_length = htons(sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr));  // 总长度
	ip->packet_id = 0;  // 包ID
	ip->fragment_offset = 0;  // 分片偏移
	ip->time_to_live = 64; // TTL = 64
	ip->next_proto_id = IPPROTO_ICMP;  // 下一层协议为ICMP
	ip->src_addr = sip;  // 源IP地址
	ip->dst_addr = dip;  // 目标IP地址
	
	ip->hdr_checksum = 0;  // 先清零校验和
	ip->hdr_checksum = rte_ipv4_cksum(ip);  // 计算IP校验和

	// 3 icmp - ICMP头部
	struct rte_icmp_hdr *icmp = (struct rte_icmp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
	icmp->icmp_type = RTE_IP_ICMP_ECHO_REPLY;  // ICMP类型为回显应答
	icmp->icmp_code = 0;  // ICMP代码
	icmp->icmp_ident = id;  // 标识符
	icmp->icmp_seq_nb = seqnb;  // 序列号

	icmp->icmp_cksum = 0;  // 先清零校验和
	icmp->icmp_cksum = ng_checksum((uint16_t*)icmp, sizeof(struct rte_icmp_hdr));  // 计算ICMP校验和

	return 0;
}

////////////////////////////////////////////////////

#if ENABLE_ICMP

static struct rte_mbuf *ng_send_icmp(struct rte_mempool *mbuf_pool, uint8_t *dst_mac,
		uint32_t sip, uint32_t dip, uint16_t id, uint16_t seqnb) ;

// ICMP 数据包处理核心函数
// 作用：解析ICMP Echo请求，生成并发送ICMP Echo应答
static int ng_icmp_process(struct rte_mbuf *icmpmbuf, struct rte_mempool *mbuf_pool) {
    // 1. 解析以太网头部后的IP头部
    struct rte_ipv4_hdr *iphdr = rte_pktmbuf_mtod_offset(icmpmbuf, struct rte_ipv4_hdr *, 
                        sizeof(struct rte_ether_hdr));
    
    // 2. 解析IP头部后的ICMP头部
    struct rte_icmp_hdr *icmphdr = (struct rte_icmp_hdr *)(iphdr + 1);

    // 3. 仅处理 ICMP Echo 请求（ping请求）
    if (icmphdr->icmp_type != RTE_IP_ICMP_ECHO_REQUEST) {
        rte_pktmbuf_free(icmpmbuf);
        return -1;
    }

    // 4. 从ARP表获取源IP对应的MAC地址（用于应答包的目的MAC）
    uint8_t *dst_mac = ng_get_dst_macaddr(iphdr->src_addr);
    if (dst_mac == NULL) {
        // 如果ARP表中没有对应MAC，先发送ARP请求
        struct rte_mbuf *arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, gDefaultArpMac, 
            iphdr->dst_addr, iphdr->src_addr);
        
        struct inout_ring *ring = ringInstance();
        rte_ring_mp_enqueue_burst(ring->out, (void**)&arpbuf, 1, NULL);
        
        rte_pktmbuf_free(icmpmbuf);
        return -2;
    }

    // 5. 构建ICMP Echo应答包
    struct rte_mbuf *icmp_buf = ng_send_icmp(mbuf_pool, dst_mac,
        iphdr->dst_addr,  // 应答包的源IP = 请求包的目的IP
        iphdr->src_addr,  // 应答包的目的IP = 请求包的源IP
        icmphdr->icmp_ident,  // 保持请求的ID
        icmphdr->icmp_seq_nb); // 保持请求的序列号

    // 6. 将应答包放入发送环形缓冲区
    struct inout_ring *ring = ringInstance();
    rte_ring_mp_enqueue_burst(ring->out, (void**)&icmp_buf, 1, NULL);

    // 7. 释放原始请求包
    rte_pktmbuf_free(icmpmbuf);

    // 打印调试信息（可选）
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = iphdr->src_addr;
    dst_addr.s_addr = iphdr->dst_addr;
    printf("ICMP Echo Request from %s, send Reply\n", inet_ntoa(src_addr));

    return 0;
}
#endif // ENABLE_ICMP

// 发送ICMP数据包
static struct rte_mbuf *ng_send_icmp(struct rte_mempool *mbuf_pool, uint8_t *dst_mac,
		uint32_t sip, uint32_t dip, uint16_t id, uint16_t seqnb) {

	const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr);  // 总长度

	struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);  // 从内存池分配MBUF
	if (!mbuf) {
		rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");  // 分配失败则退出
	}

	
	mbuf->pkt_len = total_length;  // 设置包长度
	mbuf->data_len = total_length;  // 设置数据长度

	uint8_t *pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t *);  // 获取MBUF数据指针
	ng_encode_icmp_pkt(pkt_data, dst_mac, sip, dip, id, seqnb);  // 编码ICMP数据包

	return mbuf;  // 返回MBUF指针

}

#endif

// 打印以太网地址
static void 
print_ethaddr(const char *name, const struct rte_ether_addr *eth_addr)
{
	char buf[RTE_ETHER_ADDR_FMT_SIZE];
	rte_ether_format_addr(buf, RTE_ETHER_ADDR_FMT_SIZE, eth_addr);
	printf("%s%s", name, buf);
}

// 如果启用定时器
#if ENABLE_TIMER

// ARP请求定时器回调函数
static void
arp_request_timer_cb(__attribute__((unused)) struct rte_timer *tim,
	   void *arg) {

	struct rte_mempool *mbuf_pool = (struct rte_mempool *)arg;  // 获取内存池
	struct inout_ring *ring = ringInstance();  // 获取环形缓冲区实例

#if 0
	struct rte_mbuf *arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, ahdr->arp_data.arp_sha.addr_bytes, 
		ahdr->arp_data.arp_tip, ahdr->arp_data.arp_sip);

	rte_eth_tx_burst(gDpdkPortId, 0, &arpbuf, 1);
	rte_pktmbuf_free(arpbuf);

#endif
	
	int i = 0;
	for (i = 1;i <= 254;i ++) {  // 遍历网段内所有可能的IP地址

		uint32_t dstip = (gLocalIp & 0x00FFFFFF) | (0xFF000000 & (i << 24));  // 构建目标IP地址
/*
		struct in_addr addr;
		addr.s_addr = dstip;
		printf("arp ---> src: %s \n", inet_ntoa(addr));
*/
		struct rte_mbuf *arpbuf = NULL;
		uint8_t *dstmac = ng_get_dst_macaddr(dstip);  // 获取目标MAC地址
		if (dstmac == NULL) {

			arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, gDefaultArpMac, gLocalIp, dstip);  // 广播ARP请求
		
		} else {

			arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, dstmac, gLocalIp, dstip);  // 单播ARP请求
		}

		//rte_eth_tx_burst(gDpdkPortId, 0, &arpbuf, 1);
		//rte_pktmbuf_free(arpbuf);
		rte_ring_mp_enqueue_burst(ring->out, (void**)&arpbuf, 1, NULL);  // 将ARP包加入输出环形缓冲区
		
	}
	
}

#endif

// 如果启用多线程
#if ENABLE_MULTHREAD

// 包处理函数
static int pkt_process(void *arg) {

	struct rte_mempool *mbuf_pool = (struct rte_mempool *)arg;  // 获取内存池
	struct inout_ring *ring = ringInstance();  // 获取环形缓冲区实例

	while (1) {

		struct rte_mbuf *mbufs[BURST_SIZE];
		unsigned num_recvd = rte_ring_mc_dequeue_burst(ring->in, (void**)mbufs, BURST_SIZE, NULL);  // 从输入环形缓冲区取出数据包
		
		unsigned i = 0;
		for (i = 0;i < num_recvd;i ++) {

			struct rte_ether_hdr *ehdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);  // 获取以太网头部

			if (ehdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {  // 如果是IPv4包

				struct rte_ipv4_hdr *iphdr =  rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr *, 
				sizeof(struct rte_ether_hdr));  // 获取IP头部

				
#if 1 // arp table
				ng_arp_entry_insert(iphdr->src_addr, ehdr->s_addr.addr_bytes);  // 更新ARP表
#endif
			
				if (iphdr->next_proto_id == IPPROTO_UDP) {  // UDP协议
					udp_process(mbufs[i]);
				} else if (iphdr->next_proto_id == IPPROTO_TCP) {  // TCP协议
					ng_tcp_process(mbufs[i]);
				} 
                // ========== 新增 ICMP 处理分支 ==========
                #if ENABLE_ICMP
                else if (iphdr->next_proto_id == IPPROTO_ICMP) {
                    ng_icmp_process(mbufs[i], mbuf_pool); // 调用ICMP处理函数
                }
                #endif
                // ======================================
				else {
					rte_kni_tx_burst(global_kni, mbufs, num_recvd);  // 发送到KNI
					printf("other proto --> rte_kni_handle_request\n");
				}
			} else {
				rte_kni_tx_burst(global_kni, mbufs, num_recvd);  // 发送到KNI
				printf("non-ipv4 --> rte_kni_handle_request\n");
			}
		}

		rte_kni_handle_request(global_kni);  // 处理KNI请求

#if ENABLE_UDP_APP
		udp_out(mbuf_pool);  // UDP输出处理
#endif

#if ENABLE_TCP_APP
		ng_tcp_out(mbuf_pool);  // TCP输出处理
#endif
	}

	return 0;
}

#endif

// 如果启用UDP应用
#if ENABLE_UDP_APP

struct localhost { // 本地主机结构体

	int fd;  // 文件描述符

	//unsigned int status; // 状态
	uint32_t localip; // 本地IP -> MAC映射
	uint8_t localmac[RTE_ETHER_ADDR_LEN];  // 本地MAC地址
	uint16_t localport;  // 本地端口

	uint8_t protocol;  // 协议类型

	struct rte_ring *sndbuf;  // 发送缓冲区
	struct rte_ring *rcvbuf;  // 接收缓冲区

	struct localhost *prev; // 前一个指针
	struct localhost *next;  // 后一个指针

	pthread_cond_t cond;  // 条件变量
	pthread_mutex_t mutex;  // 互斥锁

};

static struct localhost *lhost = NULL;  // 本地主机列表

#define DEFAULT_FD_NUM	3  // 默认文件描述符编号

#define MAX_FD_COUNT	1024  // 最大文件描述符计数

static unsigned char fd_table[MAX_FD_COUNT] = {0};  // 文件描述符位图

// 从位图获取文件描述符
static int get_fd_frombitmap(void) {

	int fd = DEFAULT_FD_NUM;
	for ( ;fd < MAX_FD_COUNT;fd ++) {
		if ((fd_table[fd/8] & (0x1 << (fd % 8))) == 0) {  // 检查位图中是否有空闲的fd
			fd_table[fd/8] |= (0x1 << (fd % 8));  // 标记该fd为已使用
			return fd;
		}
	}

	return -1;  // 没有可用的fd
	
}

// 从位图设置文件描述符为未使用
static int set_fd_frombitmap(int fd) {

	if (fd >= MAX_FD_COUNT) return -1;  // fd超出范围

	fd_table[fd/8] &= ~(0x1 << (fd % 8));  // 标记该fd为未使用

	return 0;
}

// 根据目标端口获取接受TCB
static struct ng_tcp_stream *get_accept_tcb(uint16_t dport) {

	struct ng_tcp_stream *apt;
	struct ng_tcp_table *table = tcpInstance();
	for (apt = table->tcb_set;apt != NULL;apt = apt->next) {
		if (dport == apt->dport && apt->fd == -1) {  // 查找监听端口且未分配fd的TCB
			return apt;
		}
	}

	return NULL;
}

//fd --> udp, tcp, epoll

// 根据文件描述符获取主机信息
static void* get_hostinfo_fromfd(int sockfd) {

	struct localhost *host;

	for (host = lhost; host != NULL;host = host->next) {  // 遍历UDP主机列表

		if (sockfd == host->fd) {
			return host;
		}

	}

#if ENABLE_TCP_APP

	struct ng_tcp_stream *stream = NULL;
	struct ng_tcp_table *table = tcpInstance();
	for (stream = table->tcb_set;stream != NULL;stream = stream->next) {  // 遍历TCP流列表
		if (sockfd == stream->fd) {
			return stream;
		}
	}

#endif

#if ENABLE_SINGLE_EPOLL

	struct eventpoll *ep = table->ep;
	if (ep != NULL) {
		if (ep->fd == sockfd) {
			return ep;  // 返回epoll实例
		}
	}

#endif
	
	return NULL;  // 未找到对应信息
	
}

// 根据IP和端口获取主机信息
static struct localhost * get_hostinfo_fromip_port(uint32_t dip, uint16_t port, uint8_t proto) {

	struct localhost *host;

	for (host = lhost; host != NULL;host = host->next) {  // 遍历本地主机列表

		if (dip == host->localip && port == host->localport && proto == host->protocol) {  // 匹配IP、端口和协议
			return host;
		}

	}

	
	return NULL;  // 未找到匹配的主机
	
}

////////////////////////////////////

// 卸载结构体
struct offload { //

	uint32_t sip;  // 源IP
	uint32_t dip;  // 目标IP

	uint16_t sport;  // 源端口
	uint16_t dport; // 目标端口

	int protocol;  // 协议类型

	unsigned char *data;  // 数据指针
	uint16_t length;  // 数据长度
	
}; 

// UDP处理函数
static int udp_process(struct rte_mbuf *udpmbuf) {

	struct rte_ipv4_hdr *iphdr =  rte_pktmbuf_mtod_offset(udpmbuf, struct rte_ipv4_hdr *, 
				sizeof(struct rte_ether_hdr));  // 获取IP头部
	struct rte_udp_hdr *udphdr = (struct rte_udp_hdr *)(iphdr + 1);  // 获取UDP头部

	
	struct in_addr addr;
	addr.s_addr = iphdr->src_addr;
	printf("udp_process ---> src: %s:%d \n", inet_ntoa(addr), ntohs(udphdr->src_port));  // 打印源地址和端口

	struct localhost *host = get_hostinfo_fromip_port(iphdr->dst_addr, udphdr->dst_port, iphdr->next_proto_id);  // 根据IP和端口查找本地主机
	if (host == NULL) {
		rte_pktmbuf_free(udpmbuf);  // 未找到主机则释放数据包
		return -3;
	} 

	// 创建卸载结构体
	struct offload *ol = rte_malloc("offload", sizeof(struct offload), 0);
	if (ol == NULL) {
		rte_pktmbuf_free(udpmbuf);  // 分配失败则释放数据包
		return -1;
	}

	ol->dip = iphdr->dst_addr;  // 设置目标IP
	ol->sip = iphdr->src_addr;  // 设置源IP
	ol->sport = udphdr->src_port;  // 设置源端口
	ol->dport = udphdr->dst_port;  // 设置目标端口

	
	ol->protocol = IPPROTO_UDP;  // 设置协议为UDP
	ol->length = ntohs(udphdr->dgram_len);  // 设置数据长度

	ol->data = rte_malloc("unsigned char*", ol->length - sizeof(struct rte_udp_hdr), 0);  // 分配数据空间
	if (ol->data == NULL) {

		rte_pktmbuf_free(udpmbuf);  // 分配失败则释放数据包
		rte_free(ol);  // 释放卸载结构体

		return -2;

	}
	rte_memcpy(ol->data, (unsigned char *)(udphdr+1), ol->length - sizeof(struct rte_udp_hdr));  // 复制UDP负载数据

	rte_ring_mp_enqueue(host->rcvbuf, ol); // 将卸载结构体加入接收缓冲区

	pthread_mutex_lock(&host->mutex);  // 加锁
	pthread_cond_signal(&host->cond);  // 发信号
	pthread_mutex_unlock(&host->mutex);  // 解锁

	rte_pktmbuf_free(udpmbuf);  // 释放原始数据包

	return 0;
}

// 编码UDP应用数据包
static int ng_encode_udp_apppkt(uint8_t *msg, uint32_t sip, uint32_t dip,
	uint16_t sport, uint16_t dport, uint8_t *srcmac, uint8_t *dstmac,
	unsigned char *data, uint16_t total_len) {

	// encode - 编码

	// 1 ethhdr - 以太网头部
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
	rte_memcpy(eth->s_addr.addr_bytes, srcmac, RTE_ETHER_ADDR_LEN);  // 设置源MAC地址
	rte_memcpy(eth->d_addr.addr_bytes, dstmac, RTE_ETHER_ADDR_LEN);  // 设置目标MAC地址
	eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);  // 设置以太网类型为IPv4
	

	// 2 iphdr - IP头部
	struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
	ip->version_ihl = 0x45;  // 版本和头部长度
	ip->type_of_service = 0;  // 服务类型
	ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));  // 总长度
	ip->packet_id = 0;  // 包ID
	ip->fragment_offset = 0;  // 分片偏移
	ip->time_to_live = 64; // TTL = 64
	ip->next_proto_id = IPPROTO_UDP;  // 下一层协议为UDP
	ip->src_addr = sip;  // 源IP地址
	ip->dst_addr = dip;  // 目标IP地址
	
	ip->hdr_checksum = 0;  // 先清零校验和
	ip->hdr_checksum = rte_ipv4_cksum(ip);  // 计算IP校验和

	// 3 udphdr - UDP头部
	struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
	udp->src_port = sport;  // 源端口
	udp->dst_port = dport;  // 目标端口
	uint16_t udplen = total_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr);  // UDP长度
	udp->dgram_len = htons(udplen);  // 设置数据报长度

	rte_memcpy((uint8_t*)(udp+1), data, udplen);  // 复制UDP数据

	udp->dgram_cksum = 0;  // 先清零校验和
	udp->dgram_cksum = rte_ipv4_udptcp_cksum(ip, udp);  // 计算UDP校验和

	return 0;
}

// 创建UDP数据包
static struct rte_mbuf * ng_udp_pkt(struct rte_mempool *mbuf_pool, uint32_t sip, uint32_t dip,
	uint16_t sport, uint16_t dport, uint8_t *srcmac, uint8_t *dstmac,
	uint8_t *data, uint16_t length) {

	// mempool --> mbuf - 内存池创建MBUF

	const unsigned total_len = length + 42;  // 总长度(包括头部)

	struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);  // 从内存池分配MBUF
	if (!mbuf) {
		rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");  // 分配失败则退出
	}
	mbuf->pkt_len = total_len;  // 设置包长度
	mbuf->data_len = total_len;  // 设置数据长度

	uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);  // 获取MBUF数据指针

	ng_encode_udp_apppkt(pktdata, sip, dip, sport, dport, srcmac, dstmac,
		data, total_len);  // 编码UDP应用数据包

	return mbuf;  // 返回MBUF指针

}

// 卸载到MBUF
static int udp_out(struct rte_mempool *mbuf_pool) {

	struct localhost *host;
	for (host = lhost; host != NULL; host = host->next) {  // 遍历本地主机列表

		struct offload *ol;
		int nb_snd = rte_ring_mc_dequeue(host->sndbuf, (void **)&ol);  // 从发送缓冲区取出数据
		if (nb_snd < 0) continue;  // 没有数据则继续

		struct in_addr addr;
		addr.s_addr = ol->dip;
		printf("udp_out ---> src: %s:%d \n", inet_ntoa(addr), ntohs(ol->dport));  // 打印目标地址和端口
			
		uint8_t *dstmac = ng_get_dst_macaddr(ol->dip); // 获取目标MAC地址
		if (dstmac == NULL) {

			struct rte_mbuf *arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, gDefaultArpMac, 
				ol->sip, ol->dip);  // 发送ARP请求

			struct inout_ring *ring = ringInstance();
			rte_ring_mp_enqueue_burst(ring->out, (void **)&arpbuf, 1, NULL);  // 加入输出环形缓冲区

			rte_ring_mp_enqueue(host->sndbuf, ol);  // 将数据重新加入发送缓冲区
			
		} else {

			struct rte_mbuf *udpbuf = ng_udp_pkt(mbuf_pool, ol->sip, ol->dip, ol->sport, ol->dport,
				host->localmac, dstmac, ol->data, ol->length);  // 创建UDP数据包

			
			struct inout_ring *ring = ringInstance();
			rte_ring_mp_enqueue_burst(ring->out, (void **)&udpbuf, 1, NULL);  // 加入输出环形缓冲区

		}
		

	}

	return 0;
}

////////////////////////////////////////////////

// hook - 系统调用钩子函数

// socket系统调用模拟
static int nsocket(__attribute__((unused)) int domain, int type, __attribute__((unused))  int protocol) {

	int fd = get_fd_frombitmap(); // 获取文件描述符

	if (type == SOCK_DGRAM) {  // UDP套接字

		struct localhost *host = rte_malloc("localhost", sizeof(struct localhost), 0);  // 分配本地主机结构体
		if (host == NULL) {
			return -1;
		}
		memset(host, 0, sizeof(struct localhost));  // 清零分配的内存

		host->fd = fd;  // 设置文件描述符
		
		host->protocol = IPPROTO_UDP;  // 设置协议为UDP

		host->rcvbuf = rte_ring_create("recv buffer", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建接收缓冲区
		if (host->rcvbuf == NULL) {

			rte_free(host);  // 创建失败则释放主机结构体
			return -1;
		}

	
		host->sndbuf = rte_ring_create("send buffer", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建发送缓冲区
		if (host->sndbuf == NULL) {

			rte_ring_free(host->rcvbuf);  // 创建失败则释放接收缓冲区

			rte_free(host);  // 释放主机结构体
			return -1;
		}

		pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;  // 初始化条件变量
		rte_memcpy(&host->cond, &blank_cond, sizeof(pthread_cond_t));

		pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;  // 初始化互斥锁
		rte_memcpy(&host->mutex, &blank_mutex, sizeof(pthread_mutex_t));

		LL_ADD(host, lhost);  // 添加到本地主机列表
		
	} else if (type == SOCK_STREAM) {  // TCP套接字


		struct ng_tcp_stream *stream = rte_malloc("ng_tcp_stream", sizeof(struct ng_tcp_stream), 0);  // 分配TCP流结构体
		if (stream == NULL) {
			return -1;
		}
		memset(stream, 0, sizeof(struct ng_tcp_stream));  // 清零分配的内存

		stream->fd = fd;  // 设置文件描述符
		stream->protocol = IPPROTO_TCP;  // 设置协议为TCP
		stream->next = stream->prev = NULL;  // 初始化前后指针

		stream->rcvbuf = rte_ring_create("tcp recv buffer", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建TCP接收缓冲区
		if (stream->rcvbuf == NULL) {

			rte_free(stream);  // 创建失败则释放流结构体
			return -1;
		}

	
		stream->sndbuf = rte_ring_create("tcp send buffer", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建TCP发送缓冲区
		if (stream->sndbuf == NULL) {

			rte_ring_free(stream->rcvbuf);  // 创建失败则释放接收缓冲区

			rte_free(stream);  // 释放流结构体
			return -1;
		}

		pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;  // 初始化条件变量
		rte_memcpy(&stream->cond, &blank_cond, sizeof(pthread_cond_t));

		pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;  // 初始化互斥锁
		rte_memcpy(&stream->mutex, &blank_mutex, sizeof(pthread_mutex_t));

		struct ng_tcp_table *table = tcpInstance();
		LL_ADD(stream, table->tcb_set); // 添加到TCP表(哈希)
		// get_stream_from_fd();
	}

	return fd;  // 返回文件描述符
}

// bind系统调用模拟
static int nbind(int sockfd, const struct sockaddr *addr,
                __attribute__((unused))  socklen_t addrlen) {

	void *hostinfo =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	struct localhost *host = (struct localhost *)hostinfo;
	if (host->protocol == IPPROTO_UDP) {  // UDP协议
		
		const struct sockaddr_in *laddr = (const struct sockaddr_in *)addr;
		host->localport = laddr->sin_port;  // 设置本地端口
		rte_memcpy(&host->localip, &laddr->sin_addr.s_addr, sizeof(uint32_t));  // 设置本地IP
		rte_memcpy(host->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置本地MAC

	} else if (host->protocol == IPPROTO_TCP) {  // TCP协议

		struct ng_tcp_stream *stream = (struct ng_tcp_stream *)hostinfo;
		
		const struct sockaddr_in *laddr = (const struct sockaddr_in *)addr;
		stream->dport = laddr->sin_port;  // 设置目标端口
		rte_memcpy(&stream->dip, &laddr->sin_addr.s_addr, sizeof(uint32_t));  // 设置目标IP
		rte_memcpy(stream->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置本地MAC

		stream->status = NG_TCP_STATUS_CLOSED;  // 设置状态为关闭
		
	}

	return 0;

}

///////////////////////////////////////////////

// listen系统调用模拟
static int nlisten(int sockfd, __attribute__((unused)) int backlog) { //

	void *hostinfo =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	
	struct ng_tcp_stream *stream = (struct ng_tcp_stream *)hostinfo;
	if (stream->protocol == IPPROTO_TCP) {
		stream->status = NG_TCP_STATUS_LISTEN;  // 设置状态为监听
	}

	return 0;
}

// accept系统调用模拟
static int naccept(int sockfd, struct sockaddr *addr, __attribute__((unused)) socklen_t *addrlen) {

	void *hostinfo =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	struct ng_tcp_stream *stream = (struct ng_tcp_stream *)hostinfo;
	if (stream->protocol == IPPROTO_TCP) {

		struct ng_tcp_stream *apt = NULL;

		pthread_mutex_lock(&stream->mutex);  // 加锁
		while((apt = get_accept_tcb(stream->dport)) == NULL) {  // 等待接受TCB
			pthread_cond_wait(&stream->cond, &stream->mutex);  // 等待条件变量
		} 
		pthread_mutex_unlock(&stream->mutex);  // 解锁

		apt->fd = get_fd_frombitmap();  // 分配新的文件描述符

		struct sockaddr_in *saddr = (struct sockaddr_in *)addr;
		saddr->sin_port = apt->sport;  // 设置源端口
		rte_memcpy(&saddr->sin_addr.s_addr, &apt->sip, sizeof(uint32_t));  // 设置源IP

		return apt->fd;  // 返回接受连接的文件描述符
	}

	return -1;
}

// send系统调用模拟
static ssize_t nsend(int sockfd, const void *buf, size_t len,__attribute__((unused)) int flags) {

	ssize_t length = 0;

	void *hostinfo =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	struct ng_tcp_stream *stream = (struct ng_tcp_stream *)hostinfo;
	if (stream->protocol == IPPROTO_TCP) {

		struct ng_tcp_fragment *fragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
		if (fragment == NULL) {
			return -2;
		}

		memset(fragment, 0, sizeof(struct ng_tcp_fragment));  // 清零分配的内存

		fragment->dport = stream->sport;  // 设置目标端口
		fragment->sport = stream->dport;  // 设置源端口

		fragment->acknum = stream->rcv_nxt;  // 设置确认号
		fragment->seqnum = stream->snd_nxt;  // 设置序列号

		fragment->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;  // 设置TCP标志位
		fragment->windows = TCP_INITIAL_WINDOW;  // 设置窗口大小
		fragment->hdrlen_off = 0x50;  // 设置头部长度偏移


		fragment->data = rte_malloc("unsigned char *", len+1, 0);  // 分配数据空间
		if (fragment->data == NULL) {
			rte_free(fragment);  // 分配失败则释放分片
			return -1;
		}
		memset(fragment->data, 0, len+1);  // 清零数据空间

		rte_memcpy(fragment->data, buf, len);  // 复制数据
		fragment->length = len;  // 设置数据长度
		length = fragment->length;  // 返回长度

		// int nb_snd = 0;
		rte_ring_mp_enqueue(stream->sndbuf, fragment);  // 加入发送缓冲区

	}

	
	return length;
}

// recv系统调用模拟
static ssize_t nrecv(int sockfd, void *buf, size_t len, __attribute__((unused)) int flags) {
	
	ssize_t length = 0;

	void *hostinfo =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	struct ng_tcp_stream *stream = (struct ng_tcp_stream *)hostinfo;
	if (stream->protocol == IPPROTO_TCP) {

		struct ng_tcp_fragment *fragment = NULL;
		int nb_rcv = 0;

		printf("rte_ring_mc_dequeue before\n");  // 打印调试信息
		pthread_mutex_lock(&stream->mutex);  // 加锁
		while ((nb_rcv = rte_ring_mc_dequeue(stream->rcvbuf, (void **)&fragment)) < 0) {  // 从接收缓冲区取出数据
			pthread_cond_wait(&stream->cond, &stream->mutex);  // 等待条件变量
		}
		pthread_mutex_unlock(&stream->mutex);  // 解锁
		printf("rte_ring_mc_dequeue after\n");  // 打印调试信息

		if (fragment->length > len) {  // 如果数据长度大于接收缓冲区

			rte_memcpy(buf, fragment->data, len);  // 复制部分数据

			uint32_t i = 0;
			for(i = 0;i < fragment->length-len;i ++) {
				fragment->data[i] = fragment->data[len+i];  // 移动剩余数据
			}
			fragment->length = fragment->length-len;  // 更新数据长度
			length = fragment->length;  // 设置返回长度

			rte_ring_mp_enqueue(stream->rcvbuf, fragment);  // 将分片重新加入接收缓冲区

		} else if (fragment->length == 0) {  // 如果数据长度为0

			rte_free(fragment);  // 释放分片
			return 0;
		
		} else {  // 正常情况

			rte_memcpy(buf, fragment->data, fragment->length);  // 复制数据
			length = fragment->length;  // 设置返回长度

			rte_free(fragment->data);  // 释放数据
			fragment->data = NULL;

			rte_free(fragment);  // 释放分片
			
		}

	}

	return length;
}

// recvfrom系统调用模拟
static ssize_t nrecvfrom(int sockfd, void *buf, size_t len, __attribute__((unused))  int flags,
                        struct sockaddr *src_addr, __attribute__((unused))  socklen_t *addrlen) {

	struct localhost *host =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (host == NULL) return -1;

	struct offload *ol = NULL;
	unsigned char *ptr = NULL;
	
	struct sockaddr_in *saddr = (struct sockaddr_in *)src_addr;
	
	int nb = -1;
	pthread_mutex_lock(&host->mutex);  // 加锁
	while ((nb = rte_ring_mc_dequeue(host->rcvbuf, (void **)&ol)) < 0) {  // 从接收缓冲区取出数据
		pthread_cond_wait(&host->cond, &host->mutex);  // 等待条件变量
	}
	pthread_mutex_unlock(&host->mutex);  // 解锁
	

	saddr->sin_port = ol->sport;  // 设置源端口
	rte_memcpy(&saddr->sin_addr.s_addr, &ol->sip, sizeof(uint32_t));  // 设置源IP

	if (len < ol->length) {  // 如果接收缓冲区小于数据长度

		rte_memcpy(buf, ol->data, len);  // 复制部分数据

		ptr = rte_malloc("unsigned char *", ol->length-len, 0);  // 分配剩余数据空间
		rte_memcpy(ptr, ol->data+len, ol->length-len);  // 复制剩余数据

		ol->length -= len;  // 更新数据长度
		rte_free(ol->data);  // 释放原数据
		ol->data = ptr;  // 指向新数据
		
		rte_ring_mp_enqueue(host->rcvbuf, ol);  // 将分片重新加入接收缓冲区

		return len;  // 返回复制的数据长度
		
	} else {  // 正常情况

		int length = ol->length;
		rte_memcpy(buf, ol->data, ol->length);  // 复制全部数据
		
		rte_free(ol->data);  // 释放数据
		rte_free(ol);  // 释放卸载结构体
		
		return length;  // 返回数据长度
	}

	

}

// sendto系统调用模拟
static ssize_t nsendto(int sockfd, const void *buf, size_t len, __attribute__((unused))  int flags,
                      const struct sockaddr *dest_addr, __attribute__((unused))  socklen_t addrlen) {

	
	struct localhost *host =  get_hostinfo_fromfd(sockfd);  // 根据文件描述符获取主机信息
	if (host == NULL) return -1;

	const struct sockaddr_in *daddr = (struct sockaddr_in *)dest_addr;

	struct offload *ol = rte_malloc("offload", sizeof(struct offload), 0);  // 分配卸载结构体
	if (ol == NULL) return -1;

	ol->dip = daddr->sin_addr.s_addr;  // 设置目标IP
	ol->dport = daddr->sin_port;  // 设置目标端口
	ol->sip = host->localip;  // 设置源IP
	ol->sport = host->localport;  // 设置源端口
	ol->length = len;  // 设置数据长度

	struct in_addr addr;
	addr.s_addr = ol->dip;
	printf("nsendto ---> src: %s:%d \n", inet_ntoa(addr), ntohs(ol->dport));  // 打印目标地址和端口
	

	ol->data = rte_malloc("unsigned char *", len, 0);  // 分配数据空间
	if (ol->data == NULL) {
		rte_free(ol);  // 分配失败则释放卸载结构体
		return -1;
	}

	rte_memcpy(ol->data, buf, len);  // 复制数据

	rte_ring_mp_enqueue(host->sndbuf, ol);  // 加入发送缓冲区

	return len;  // 返回数据长度
}

// close系统调用模拟
static int nclose(int fd) {

	
	void *hostinfo =  get_hostinfo_fromfd(fd);  // 根据文件描述符获取主机信息
	if (hostinfo == NULL) return -1;

	struct localhost *host = (struct localhost*)hostinfo;
	if (host->protocol == IPPROTO_UDP) {  // UDP协议

		LL_REMOVE(host, lhost);  // 从本地主机列表移除

		if (host->rcvbuf) {
			rte_ring_free(host->rcvbuf);  // 释放接收缓冲区
		}
		if (host->sndbuf) {
			rte_ring_free(host->sndbuf);  // 释放发送缓冲区
		}

		rte_free(host);  // 释放主机结构体

		set_fd_frombitmap(fd);  // 标记文件描述符为未使用
		
	} else if (host->protocol == IPPROTO_TCP) {  // TCP协议

		struct ng_tcp_stream *stream = (struct ng_tcp_stream*)hostinfo;

		if (stream->status != NG_TCP_STATUS_LISTEN) {  // 如果不是监听状态
			
			struct ng_tcp_fragment *fragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
			if (fragment == NULL) return -1;

			printf("nclose --> enter last ack\n");  // 打印调试信息
			fragment->data = NULL;  // 数据为空
			fragment->length = 0;  // 长度为0
			fragment->sport = stream->dport;  // 源端口
			fragment->dport = stream->sport;  // 目标端口

			fragment->seqnum = stream->snd_nxt;  // 序列号
			fragment->acknum = stream->rcv_nxt;  // 确认号

			fragment->tcp_flags = RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG;  // FIN和ACK标志位
			fragment->windows = TCP_INITIAL_WINDOW;  // 窗口大小
			fragment->hdrlen_off = 0x50;  // 头部长度偏移

			rte_ring_mp_enqueue(stream->sndbuf, fragment);  // 加入发送缓冲区
			stream->status = NG_TCP_STATUS_LAST_ACK;  // 设置状态为最后确认

			
			set_fd_frombitmap(fd);  // 标记文件描述符为未使用

		} else { // nsocket  // 监听状态

			struct ng_tcp_table *table = tcpInstance();
			LL_REMOVE(stream, table->tcb_set);	// 从TCP表移除

			rte_free(stream);  // 释放流结构体

		}
	}

	return 0;
}

#define UDP_APP_RECV_BUFFER_SIZE	128  // UDP应用接收缓冲区大小

// UDP服务器入口函数
static int udp_server_entry(__attribute__((unused))  void *arg) {

	int connfd = nsocket(AF_INET, SOCK_DGRAM, 0);  // 创建UDP套接字
	if (connfd == -1) {
		printf("sockfd failed\n");  // 创建失败
		return -1;
	} 

	struct sockaddr_in localaddr, clientaddr; // struct sockaddr 
	memset(&localaddr, 0, sizeof(struct sockaddr_in));  // 清零本地地址结构体

	localaddr.sin_port = htons(8889);  // 设置本地端口
	localaddr.sin_family = AF_INET;  // 设置地址族
	localaddr.sin_addr.s_addr = inet_addr("192.168.3.100"); // 0.0.0.0  设置本地IP
	

	nbind(connfd, (struct sockaddr*)&localaddr, sizeof(localaddr));  // 绑定套接字

	char buffer[UDP_APP_RECV_BUFFER_SIZE] = {0};  // 接收缓冲区
	socklen_t addrlen = sizeof(clientaddr);
	while (1) {

		if (nrecvfrom(connfd, buffer, UDP_APP_RECV_BUFFER_SIZE, 0, 
			(struct sockaddr*)&clientaddr, &addrlen) < 0) {  // 接收数据

			continue;

		} else {

			printf("recv from %s:%d, data:%s\n", inet_ntoa(clientaddr.sin_addr), 
				ntohs(clientaddr.sin_port), buffer);  // 打印收到的数据
			nsendto(connfd, buffer, strlen(buffer), 0, 
				(struct sockaddr*)&clientaddr, sizeof(clientaddr));  // 回复数据
		}

	}

	nclose(connfd);  // 关闭套接字

}

#endif

//////////////////////////////////////

#if ENABLE_TCP_APP // ngtcp

// <sip, dip, sport, dport, proto> --> tcb
// 根据四元组搜索TCP流
static struct ng_tcp_stream * ng_tcp_stream_search(uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport) { // proto

	struct ng_tcp_table *table = tcpInstance();  // 获取TCP表实例

	struct ng_tcp_stream *iter;
	for (iter = table->tcb_set;iter != NULL; iter = iter->next) { // established  遍历已建立连接的流

		if (iter->sip == sip && iter->dip == dip && 
			iter->sport == sport && iter->dport == dport) {  // 匹配四元组
			return iter;
		}

	}

	for (iter = table->tcb_set;iter != NULL; iter = iter->next) {

		if (iter->dport == dport && iter->status == NG_TCP_STATUS_LISTEN) { // listen  查找监听端口
			return iter;
		}

	}

	return NULL;  // 未找到匹配的流
}

// 创建TCP流
static struct ng_tcp_stream * ng_tcp_stream_create(uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport) { // proto

	// tcp --> status  TCP状态管理
	struct ng_tcp_stream *stream = rte_malloc("ng_tcp_stream", sizeof(struct ng_tcp_stream), 0);  // 分配TCP流
	if (stream == NULL) return NULL;

	stream->sip = sip;  // 源IP
	stream->dip = dip;  // 目标IP
	stream->sport = sport;  // 源端口
	stream->dport = dport;  // 目标端口
	stream->protocol = IPPROTO_TCP;  // 协议类型
	stream->fd = -1; //unused  未分配文件描述符

	// 
	stream->status = NG_TCP_STATUS_LISTEN;  // 设置状态为监听

	printf("ng_tcp_stream_create\n");  // 打印调试信息
	//
	char sbufname[32] = {0};
	sprintf(sbufname, "sndbuf%x%d", sip, sport);  // 构建发送缓冲区名称
	stream->sndbuf = rte_ring_create(sbufname, RING_SIZE, rte_socket_id(), 0);  // 创建发送缓冲区
	
	char rbufname[32] = {0};
	sprintf(rbufname, "bufname%x%d", sip, sport);  // 构建接收缓冲区名称
	stream->rcvbuf = rte_ring_create(rbufname, RING_SIZE, rte_socket_id(), 0);  // 创建接收缓冲区
	
	// seq num  序列号
	uint32_t next_seed = time(NULL);  // 获取时间种子
	stream->snd_nxt = rand_r(&next_seed) % TCP_MAX_SEQ;  // 生成随机序列号
	rte_memcpy(stream->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);  // 设置本地MAC

	pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;  // 初始化条件变量
	rte_memcpy(&stream->cond, &blank_cond, sizeof(pthread_cond_t));

	pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;  // 初始化互斥锁
	rte_memcpy(&stream->mutex, &blank_mutex, sizeof(pthread_mutex_t));

	//struct ng_tcp_table *table = tcpInstance();
	//LL_ADD(stream, table->tcb_set);  // 添加到TCP表

	return stream;  // 返回TCP流指针
}

// 处理监听状态的TCP
static int ng_tcp_handle_listen(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr, struct rte_ipv4_hdr *iphdr) {

	if (tcphdr->tcp_flags & RTE_TCP_SYN_FLAG)  {  // 如果是SYN包
		//stream --> listenfd  流指向监听套接字
		if (stream->status == NG_TCP_STATUS_LISTEN) {

			struct ng_tcp_table *table = tcpInstance();
			struct ng_tcp_stream *syn = ng_tcp_stream_create(iphdr->src_addr, iphdr->dst_addr, tcphdr->src_port, tcphdr->dst_port);  // 创建新的TCP流
			LL_ADD(syn, table->tcb_set);  // 添加到TCP表


			struct ng_tcp_fragment *fragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
			if (fragment == NULL) return -1;
			memset(fragment, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

			fragment->sport = tcphdr->dst_port;  // 源端口
			fragment->dport = tcphdr->src_port;  // 目标端口

			struct in_addr addr;
			addr.s_addr = syn->sip;
			printf("tcp ---> src: %s:%d ", inet_ntoa(addr), ntohs(tcphdr->src_port));  // 打印源地址

			
			addr.s_addr = syn->dip;
			printf("  ---> dst: %s:%d \n", inet_ntoa(addr), ntohs(tcphdr->dst_port));  // 打印目标地址

			fragment->seqnum = syn->snd_nxt;  // 序列号
			fragment->acknum = ntohl(tcphdr->sent_seq) + 1;  // 确认号
			syn->rcv_nxt = fragment->acknum;  // 更新接收下一个序列号
			
			fragment->tcp_flags = (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG);  // SYN和ACK标志位
			fragment->windows = TCP_INITIAL_WINDOW;  // 窗口大小
			fragment->hdrlen_off = 0x50;  // 头部长度偏移
			
			fragment->data = NULL;  // 数据为空
			fragment->length = 0;  // 长度为0

			rte_ring_mp_enqueue(syn->sndbuf, fragment);  // 加入发送缓冲区
			
			syn->status = NG_TCP_STATUS_SYN_RCVD;  // 设置状态为收到SYN
		}

	}

	return 0;
}

// 处理收到SYN状态的TCP
static int ng_tcp_handle_syn_rcvd(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr) {

	if (tcphdr->tcp_flags & RTE_TCP_ACK_FLAG) {  // 如果是ACK包

		if (stream->status == NG_TCP_STATUS_SYN_RCVD) {  // 如果是收到SYN状态

			uint32_t acknum = ntohl(tcphdr->recv_ack);  // 获取确认号
			if (acknum == stream->snd_nxt + 1) {  // 检查确认号是否正确
				// 
			}

			stream->status = NG_TCP_STATUS_ESTABLISHED;  // 设置状态为已建立连接

			// accept  接受连接
			struct ng_tcp_stream *listener = ng_tcp_stream_search(0, 0, 0, stream->dport);  // 搜索监听者
			if (listener == NULL) {
				rte_exit(EXIT_FAILURE, "ng_tcp_stream_search failed\n");  // 搜索失败则退出
			}

			pthread_mutex_lock(&listener->mutex);  // 加锁
			pthread_cond_signal(&listener->cond);  // 发信号
			pthread_mutex_unlock(&listener->mutex);  // 解锁
			
#if ENABLE_SINGLE_EPOLL

			struct ng_tcp_table *table = tcpInstance();
			epoll_event_callback(table->ep, listener->fd, EPOLLIN);  // 回调epoll

#endif

		}

	}
	return 0;
}

// 将TCP数据加入接收缓冲区
static int ng_tcp_enqueue_recvbuffer(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr, int tcplen) {

	// recv buffer  接收缓冲区
	struct ng_tcp_fragment *rfragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
	if (rfragment == NULL) return -1;
	memset(rfragment, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

	rfragment->dport = ntohs(tcphdr->dst_port);  // 目标端口
	rfragment->sport = ntohs(tcphdr->src_port);  // 源端口

	uint8_t hdrlen = tcphdr->data_off >> 4;  // 头部长度
	int payloadlen = tcplen - hdrlen * 4; //  载荷长度
	if (payloadlen > 0) {  // 如果有载荷数据
		
		uint8_t *payload = (uint8_t*)tcphdr + hdrlen * 4;  // 获取载荷指针

		rfragment->data = rte_malloc("unsigned char *", payloadlen+1, 0);  // 分配数据空间
		if (rfragment->data == NULL) {
			rte_free(rfragment);  // 分配失败则释放分片
			return -1;
		}
		memset(rfragment->data, 0, payloadlen+1);  // 清零数据空间

		rte_memcpy(rfragment->data, payload, payloadlen);  // 复制载荷数据
		rfragment->length = payloadlen;  // 设置数据长度

	} else if (payloadlen == 0) {  // 如果没有载荷数据

		rfragment->length = 0;  // 长度为0
		rfragment->data = NULL;  // 数据为空

	}
	rte_ring_mp_enqueue(stream->rcvbuf, rfragment);  // 加入接收缓冲区

	pthread_mutex_lock(&stream->mutex);  // 加锁
	pthread_cond_signal(&stream->cond);  // 发信号
	pthread_mutex_unlock(&stream->mutex);  // 解锁

	return 0;
}

//////////////////////////////

// 发送ACK包
static int ng_tcp_send_ackpkt(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr) {

	struct ng_tcp_fragment *ackfrag = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配ACK分片
	if (ackfrag == NULL) return -1;
	memset(ackfrag, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

	ackfrag->dport = tcphdr->src_port;  // 目标端口
	ackfrag->sport = tcphdr->dst_port;  // 源端口

	// remote  远程
	printf("ng_tcp_send_ackpkt: %d, %d\n", stream->rcv_nxt, ntohs(tcphdr->sent_seq));  // 打印调试信息
	

	ackfrag->acknum = stream->rcv_nxt;  // 确认号
	ackfrag->seqnum = stream->snd_nxt;  // 序列号

	ackfrag->tcp_flags = RTE_TCP_ACK_FLAG;  // ACK标志位
	ackfrag->windows = TCP_INITIAL_WINDOW;  // 窗口大小
	ackfrag->hdrlen_off = 0x50;  // 头部长度偏移
	ackfrag->data = NULL;  // 数据为空
	ackfrag->length = 0;  // 长度为0
	
	rte_ring_mp_enqueue(stream->sndbuf, ackfrag);  // 加入发送缓冲区

	return 0;
}

// 处理已建立连接状态的TCP
static int ng_tcp_handle_established(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr, int tcplen) {

	if (tcphdr->tcp_flags & RTE_TCP_SYN_FLAG) {  // SYN标志位
		//
	} 
	if (tcphdr->tcp_flags & RTE_TCP_PSH_FLAG) { //  PSH标志位

		// recv buffer  接收缓冲区
#if 0
		struct ng_tcp_fragment *rfragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
		if (rfragment == NULL) return -1;
		memset(rfragment, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

		rfragment->dport = ntohs(tcphdr->dst_port);  // 目标端口
		rfragment->sport = ntohs(tcphdr->src_port);  // 源端口

		uint8_t hdrlen = tcphdr->data_off >> 4;  // 头部长度
		int payloadlen = tcplen - hdrlen * 4;  // 载荷长度
		if (payloadlen > 0) {  // 如果有载荷数据
			
			uint8_t *payload = (uint8_t*)tcphdr + hdrlen * 4;  // 获取载荷指针

			rfragment->data = rte_malloc("unsigned char *", payloadlen+1, 0);  // 分配数据空间
			if (rfragment->data == NULL) {
				rte_free(rfragment);  // 分配失败则释放分片
				return -1;
			}
			memset(rfragment->data, 0, payloadlen+1);  // 清零数据空间

			rte_memcpy(rfragment->data, payload, payloadlen);  // 复制载荷数据
			rfragment->length = payloadlen;  // 设置数据长度

			printf("tcp : %s\n", rfragment->data);  // 打印数据
		}
		rte_ring_mp_enqueue(stream->rcvbuf, rfragment);  // 加入接收缓冲区
#else

		ng_tcp_enqueue_recvbuffer(stream, tcphdr, tcplen);  // 加入接收缓冲区
		
#if ENABLE_SINGLE_EPOLL

		struct ng_tcp_table *table = tcpInstance();
		epoll_event_callback(table->ep, stream->fd, EPOLLIN);  // 回调epoll

#endif


#endif


#if 0
		// ack pkt  ACK包
		struct ng_tcp_fragment *ackfrag = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配ACK分片
		if (ackfrag == NULL) return -1;
		memset(ackfrag, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

		ackfrag->dport = tcphdr->src_port;  // 目标端口
		ackfrag->sport = tcphdr->dst_port;  // 源端口

		// remote  远程
		
		printf("ng_tcp_handle_established: %d, %d\n", stream->rcv_nxt, ntohs(tcphdr->sent_seq));  // 打印调试信息
		
		
		stream->rcv_nxt = stream->rcv_nxt + payloadlen;  // 更新接收下一个序列号
		// local  本地
		stream->snd_nxt = ntohl(tcphdr->recv_ack);  // 更新发送下一个序列号
		//ackfrag->

		ackfrag->acknum = stream->rcv_nxt;  // 确认号
		ackfrag->seqnum = stream->snd_nxt;  // 序列号

		ackfrag->tcp_flags = RTE_TCP_ACK_FLAG;  // ACK标志位
		ackfrag->windows = TCP_INITIAL_WINDOW;  // 窗口大小
		ackfrag->hdrlen_off = 0x50;  // 头部长度偏移
		ackfrag->data = NULL;  // 数据为空
		ackfrag->length = 0;  // 长度为0
		
		rte_ring_mp_enqueue(stream->sndbuf, ackfrag);  // 加入发送缓冲区

#else

		uint8_t hdrlen = tcphdr->data_off >> 4;  // 头部长度
		int payloadlen = tcplen - hdrlen * 4;  // 载荷长度
		
		stream->rcv_nxt = stream->rcv_nxt + payloadlen;  // 更新接收下一个序列号
		stream->snd_nxt = ntohl(tcphdr->recv_ack);  // 更新发送下一个序列号
		
		ng_tcp_send_ackpkt(stream, tcphdr);  // 发送ACK包
		
#endif
		// echo pkt  回显包
#if 0
		struct ng_tcp_fragment *echofrag = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配回显分片
		if (echofrag == NULL) return -1;
		memset(echofrag, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

		echofrag->dport = tcphdr->src_port;  // 目标端口
		echofrag->sport = tcphdr->dst_port;  // 源端口

		echofrag->acknum = stream->rcv_nxt;  // 确认号
		echofrag->seqnum = stream->snd_nxt;  // 序列号

		echofrag->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;  // ACK和PSH标志位
		echofrag->windows = TCP_INITIAL_WINDOW;  // 窗口大小
		echofrag->hdrlen_off = 0x50;  // 头部长度偏移

		uint8_t *payload = (uint8_t*)tcphdr + hdrlen * 4;  // 获取载荷指针

		echofrag->data = rte_malloc("unsigned char *", payloadlen, 0);  // 分配数据空间
		if (echofrag->data == NULL) {
			rte_free(echofrag);  // 分配失败则释放回显分片
			return -1;
		}
		memset(echofrag->data, 0, payloadlen);  // 清零数据空间

		rte_memcpy(echofrag->data, payload, payloadlen);  // 复制载荷数据
		echofrag->length = payloadlen;  // 设置数据长度

		rte_ring_mp_enqueue(stream->sndbuf, echofrag);  // 加入发送缓冲区
#endif

	}
	if (tcphdr->tcp_flags & RTE_TCP_ACK_FLAG) {  // ACK标志位

	}
	if (tcphdr->tcp_flags & RTE_TCP_FIN_FLAG) {  // FIN标志位

		stream->status = NG_TCP_STATUS_CLOSE_WAIT;  // 设置状态为关闭等待

#if 0

		struct ng_tcp_fragment *rfragment = rte_malloc("ng_tcp_fragment", sizeof(struct ng_tcp_fragment), 0);  // 分配TCP分片
		if (rfragment == NULL) return -1;
		memset(rfragment, 0, sizeof(struct ng_tcp_fragment));  // 清零分片

		rfragment->dport = ntohs(tcphdr->dst_port);  // 目标端口
		rfragment->sport = ntohs(tcphdr->src_port);  // 源端口

		uint8_t hdrlen = tcphdr->data_off >> 4;  // 头部长度
		int payloadlen = tcplen - hdrlen * 4;  // 载荷长度

		rfragment->length = 0;  // 长度为0
		rfragment->data = NULL;  // 数据为空
		
		rte_ring_mp_enqueue(stream->rcvbuf, rfragment);  // 加入接收缓冲区
		
#else

		ng_tcp_enqueue_recvbuffer(stream, tcphdr, tcphdr->data_off >> 4);  // 加入接收缓冲区

#if ENABLE_SINGLE_EPOLL

		struct ng_tcp_table *table = tcpInstance();
		epoll_event_callback(table->ep, stream->fd, EPOLLIN);  // 回调epoll

#endif


#endif
		// send ack ptk  发送ACK包
		stream->rcv_nxt = stream->rcv_nxt + 1;  // 更新接收下一个序列号
		stream->snd_nxt = ntohl(tcphdr->recv_ack);  // 更新发送下一个序列号
		
		ng_tcp_send_ackpkt(stream, tcphdr);  // 发送ACK包

	}

	return 0;
}

// 处理关闭等待状态的TCP
static int ng_tcp_handle_close_wait(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr) {

	if (tcphdr->tcp_flags & RTE_TCP_FIN_FLAG) { //  FIN标志位

		if (stream->status == NG_TCP_STATUS_CLOSE_WAIT) {  // 如果是关闭等待状态

			

		}

	}

	
	return 0;

}

// 处理最后确认状态的TCP
static int ng_tcp_handle_last_ack(struct ng_tcp_stream *stream, struct rte_tcp_hdr *tcphdr) {

	if (tcphdr->tcp_flags & RTE_TCP_ACK_FLAG) {  // 如果是ACK包

		if (stream->status == NG_TCP_STATUS_LAST_ACK) {  // 如果是最后确认状态

			stream->status = NG_TCP_STATUS_CLOSED;  // 设置状态为关闭

			printf("ng_tcp_handle_last_ack\n");  // 打印调试信息
			struct ng_tcp_table *table = tcpInstance();
			LL_REMOVE(stream, table->tcb_set);  // 从TCP表移除

			rte_ring_free(stream->sndbuf);  // 释放发送缓冲区
			rte_ring_free(stream->rcvbuf);  // 释放接收缓冲区

			rte_free(stream);  // 释放流结构体

		}

	}

	return 0;
}

// <tcb> --> tcp  TCP处理函数
static int ng_tcp_process(struct rte_mbuf *tcpmbuf) {

	struct rte_ipv4_hdr *iphdr =  rte_pktmbuf_mtod_offset(tcpmbuf, struct rte_ipv4_hdr *, 
				sizeof(struct rte_ether_hdr));  // 获取IP头部
	struct rte_tcp_hdr *tcphdr = (struct rte_tcp_hdr *)(iphdr + 1);	 // 获取TCP头部

	// tcphdr, rte_ipv4_udptcp_cksum  TCP头部校验
	uint16_t tcpcksum = tcphdr->cksum;
	tcphdr->cksum = 0;
	uint16_t cksum = rte_ipv4_udptcp_cksum(iphdr, tcphdr);  // 计算校验和
	
#if 1 //
	if (cksum != tcpcksum) { //  校验和不匹配
		printf("cksum: %x, tcp cksum: %x\n", cksum, tcpcksum);  // 打印校验和
		rte_pktmbuf_free(tcpmbuf);  // 释放数据包
		return -1;
	}
#endif

	struct ng_tcp_stream *stream = ng_tcp_stream_search(iphdr->src_addr, iphdr->dst_addr, 
		tcphdr->src_port, tcphdr->dst_port);  // 搜索TCP流
	if (stream == NULL) { 
		rte_pktmbuf_free(tcpmbuf);  // 未找到流则释放数据包
		return -2;
	}

	switch (stream->status) {  // 根据TCP状态处理

		case NG_TCP_STATUS_CLOSED: //client  客户端状态
			break;
			
		case NG_TCP_STATUS_LISTEN: // server  服务器监听状态
			ng_tcp_handle_listen(stream, tcphdr, iphdr);  // 处理监听状态
			break;

		case NG_TCP_STATUS_SYN_RCVD: // server  服务器收到SYN状态
			ng_tcp_handle_syn_rcvd(stream, tcphdr);  // 处理收到SYN状态
			break;

		case NG_TCP_STATUS_SYN_SENT: // client  客户端发送SYN状态
			break;

		case NG_TCP_STATUS_ESTABLISHED: { // server | client  已建立连接状态

			int tcplen = ntohs(iphdr->total_length) - sizeof(struct rte_ipv4_hdr);  // TCP长度
			
			ng_tcp_handle_established(stream, tcphdr, tcplen);  // 处理已建立连接状态
			
			break;
		}
		case NG_TCP_STATUS_FIN_WAIT_1: //  ~client  客户端FIN等待1状态
			break;
			
		case NG_TCP_STATUS_FIN_WAIT_2: // ~client  客户端FIN等待2状态
			break;
			
		case NG_TCP_STATUS_CLOSING: // ~client  客户端关闭中状态
			break;
			
		case NG_TCP_STATUS_TIME_WAIT: // ~client  客户端时间等待状态
			break;

		case NG_TCP_STATUS_CLOSE_WAIT: // ~server  服务器关闭等待状态
			ng_tcp_handle_close_wait(stream, tcphdr);  // 处理关闭等待状态
			break;
			
		case NG_TCP_STATUS_LAST_ACK:  // ~server  服务器最后确认状态
			ng_tcp_handle_last_ack(stream, tcphdr);  // 处理最后确认状态
			break;

	}

	rte_pktmbuf_free(tcpmbuf);  // 释放数据包

	return 0;
}

/////////////////////////

// 编码TCP应用数据包
static int ng_encode_tcp_apppkt(uint8_t *msg, uint32_t sip, uint32_t dip,
	uint8_t *srcmac, uint8_t *dstmac, struct ng_tcp_fragment *fragment) {

	// encode  编码
	const unsigned total_len = fragment->length + sizeof(struct rte_ether_hdr) +
							sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_tcp_hdr) + 
							fragment->optlen * sizeof(uint32_t);  // 总长度

	// 1 ethhdr - 以太网头部
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
	rte_memcpy(eth->s_addr.addr_bytes, srcmac, RTE_ETHER_ADDR_LEN);  // 设置源MAC地址
	rte_memcpy(eth->d_addr.addr_bytes, dstmac, RTE_ETHER_ADDR_LEN);  // 设置目标MAC地址
	eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);  // 设置以太网类型为IPv4
	

	// 2 iphdr - IP头部
	struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
	ip->version_ihl = 0x45;  // 版本和头部长度
	ip->type_of_service = 0;  // 服务类型
	ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));  // 总长度
	ip->packet_id = 0;  // 包ID
	ip->fragment_offset = 0;  // 分片偏移
	ip->time_to_live = 64; // TTL = 64
	ip->next_proto_id = IPPROTO_TCP;  // 下一层协议为TCP
	ip->src_addr = sip;  // 源IP地址
	ip->dst_addr = dip;  // 目标IP地址
	
	ip->hdr_checksum = 0;  // 先清零校验和
	ip->hdr_checksum = rte_ipv4_cksum(ip);  // 计算IP校验和

	// 3 udphdr - TCP头部

	struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
	tcp->src_port = fragment->sport;  // 源端口
	tcp->dst_port = fragment->dport;  // 目标端口
	tcp->sent_seq = htonl(fragment->seqnum);  // 序列号
	tcp->recv_ack = htonl(fragment->acknum);  // 确认号

	tcp->data_off = fragment->hdrlen_off;  // 数据偏移
	tcp->rx_win = fragment->windows;  // 接收窗口
	tcp->tcp_urp = fragment->tcp_urp;  // 紧急指针
	tcp->tcp_flags = fragment->tcp_flags;  // TCP标志位

	if (fragment->data != NULL) {
		uint8_t *payload = (uint8_t*)(tcp+1) + fragment->optlen * sizeof(uint32_t);  // 获取载荷指针
		rte_memcpy(payload, fragment->data, fragment->length);  // 复制数据
	}

	tcp->cksum = 0;  // 先清零校验和
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);  // 计算TCP校验和

	return 0;
}

// 创建TCP数据包
static struct rte_mbuf * ng_tcp_pkt(struct rte_mempool *mbuf_pool, uint32_t sip, uint32_t dip,
	uint8_t *srcmac, uint8_t *dstmac, struct ng_tcp_fragment *fragment) {

	// mempool --> mbuf - 内存池创建MBUF

	const unsigned total_len = fragment->length + sizeof(struct rte_ether_hdr) +
							sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_tcp_hdr) + 
							fragment->optlen * sizeof(uint32_t);  // 总长度

	struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);  // 从内存池分配MBUF
	if (!mbuf) {
		rte_exit(EXIT_FAILURE, "ng_tcp_pkt rte_pktmbuf_alloc\n");  // 分配失败则退出
	}
	mbuf->pkt_len = total_len;  // 设置包长度
	mbuf->data_len = total_len;  // 设置数据长度

	uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);  // 获取MBUF数据指针

	ng_encode_tcp_apppkt(pktdata, sip, dip, srcmac, dstmac, fragment);  // 编码TCP应用数据包

	return mbuf;  // 返回MBUF指针

}

// struct localhost , struct tcp_stream  本地主机和TCP流

// TCP输出函数
static int ng_tcp_out(struct rte_mempool *mbuf_pool) {

	struct ng_tcp_table *table = tcpInstance();  // 获取TCP表实例
	
	struct ng_tcp_stream *stream;
	for (stream = table->tcb_set;stream != NULL;stream = stream->next) {  // 遍历TCP流

		if (stream->sndbuf == NULL) continue; // listener  如果是监听者则跳过

		struct ng_tcp_fragment *fragment = NULL;		
		int nb_snd = rte_ring_mc_dequeue(stream->sndbuf, (void**)&fragment);  // 从发送缓冲区取出数据
		if (nb_snd < 0) continue;  // 没有数据则跳过

		uint8_t *dstmac = ng_get_dst_macaddr(stream->sip); //  获取目标MAC地址
		if (dstmac == NULL) {

			//printf("ng_send_arp\n");
			struct rte_mbuf *arpbuf = ng_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, gDefaultArpMac, 
				stream->dip, stream->sip);  // 发送ARP请求

			struct inout_ring *ring = ringInstance();
			rte_ring_mp_enqueue_burst(ring->out, (void **)&arpbuf, 1, NULL);  // 加入输出环形缓冲区

			rte_ring_mp_enqueue(stream->sndbuf, fragment);  // 将分片重新加入发送缓冲区

		} else {

			struct rte_mbuf *tcpbuf = ng_tcp_pkt(mbuf_pool, stream->dip, stream->sip, stream->localmac, dstmac, fragment);  // 创建TCP数据包

			struct inout_ring *ring = ringInstance();
			rte_ring_mp_enqueue_burst(ring->out, (void **)&tcpbuf, 1, NULL);  // 加入输出环形缓冲区

			if (fragment->data != NULL)
				rte_free(fragment->data);  // 释放数据
			
			rte_free(fragment);  // 释放分片
		}

	}

	return 0;
}

//////////////////////////////

#if ENABLE_SINGLE_EPOLL

// 3 + 1  epoll操作

// epoll事件回调函数
int epoll_event_callback(struct eventpoll *ep, int sockid, uint32_t event) {

	struct epitem tmp;
	tmp.sockfd = sockid;
	struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);  // 在红黑树中查找
	if (!epi) {
		printf("rbtree not exist\n");  // 红黑树不存在
		return -1;
	}
	if (epi->rdy) {
		epi->event.events |= event;  // 添加事件
		return 1;
	} 

	printf("epoll_event_callback --> %d\n", epi->sockfd);  // 打印调试信息
	
	pthread_spin_lock(&ep->lock);  // 加锁
	epi->rdy = 1;  // 设置就绪状态
	LIST_INSERT_HEAD(&ep->rdlist, epi, rdlink);  // 插入就绪列表
	ep->rdnum ++;  // 就绪数量加一
	pthread_spin_unlock(&ep->lock);  // 解锁

	pthread_mutex_lock(&ep->cdmtx);  // 加锁

	pthread_cond_signal(&ep->cond);  // 发信号
	pthread_mutex_unlock(&ep->cdmtx);  // 解锁

}

// eventpoll --> tcp_table->ep;  epoll实例指向TCP表
int nepoll_create(int size) {

	if (size <= 0) return -1;  // 大小无效

	// epfd --> struct eventpoll  epoll文件描述符指向epoll实例
	int epfd = get_fd_frombitmap(); //tcp, udp  获取文件描述符
	
	struct eventpoll *ep = (struct eventpoll*)rte_malloc("eventpoll", sizeof(struct eventpoll), 0);  // 分配epoll实例
	if (!ep) {
		set_fd_frombitmap(epfd);  // 释放文件描述符
		return -1;
	}

	struct ng_tcp_table *table = tcpInstance();
	table->ep = ep;  // 设置TCP表的epoll实例
	
	ep->fd = epfd;  // 设置epoll文件描述符
	ep->rbcnt = 0;  // 红黑树计数
	RB_INIT(&ep->rbr);  // 初始化红黑树
	LIST_INIT(&ep->rdlist);  // 初始化就绪列表

	if (pthread_mutex_init(&ep->mtx, NULL)) {  // 初始化互斥锁
		free(ep);  // 初始化失败则释放epoll实例
		set_fd_frombitmap(epfd);  // 释放文件描述符
		
		return -2;
	}

	if (pthread_mutex_init(&ep->cdmtx, NULL)) {  // 初始化条件变量互斥锁
		pthread_mutex_destroy(&ep->mtx);  // 销毁第一个互斥锁
		free(ep);  // 释放epoll实例
		set_fd_frombitmap(epfd);  // 释放文件描述符
		return -2;
	}

	if (pthread_cond_init(&ep->cond, NULL)) {  // 初始化条件变量
		pthread_mutex_destroy(&ep->cdmtx);  // 销毁条件变量互斥锁
		pthread_mutex_destroy(&ep->mtx);  // 销毁第一个互斥锁
		free(ep);  // 释放epoll实例
		set_fd_frombitmap(epfd);  // 释放文件描述符
		return -2;
	}

	if (pthread_spin_init(&ep->lock, PTHREAD_PROCESS_SHARED)) {  // 初始化自旋锁
		pthread_cond_destroy(&ep->cond);  // 销毁条件变量
		pthread_mutex_destroy(&ep->cdmtx);  // 销毁条件变量互斥锁
		pthread_mutex_destroy(&ep->mtx);  // 销毁第一个互斥锁
		free(ep);  // 释放epoll实例

		set_fd_frombitmap(epfd);  // 释放文件描述符
		return -2;
	}

	return epfd;  // 返回epoll文件描述符

}

// epoll控制函数
int nepoll_ctl(int epfd, int op, int sockid, struct epoll_event *event) {
	
	struct eventpoll *ep = (struct eventpoll*)get_hostinfo_fromfd(epfd);  // 根据文件描述符获取epoll实例
	if (!ep || (!event && op != EPOLL_CTL_DEL)) {
		errno = -EINVAL;  // 参数无效
		return -1;
	}

	if (op == EPOLL_CTL_ADD) {  // 添加操作

		pthread_mutex_lock(&ep->mtx);  // 加锁

		struct epitem tmp;
		tmp.sockfd = sockid;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);  // 在红黑树中查找
		if (epi) {
			pthread_mutex_unlock(&ep->mtx);  // 解锁
			return -1;
		}

		epi = (struct epitem*)rte_malloc("epitem", sizeof(struct epitem), 0);  // 分配epitem
		if (!epi) {
			pthread_mutex_unlock(&ep->mtx);  // 解锁
			rte_errno = -ENOMEM;  // 内存不足
			return -1;
		}
		
		epi->sockfd = sockid;  // 设置文件描述符
		memcpy(&epi->event, event, sizeof(struct epoll_event));  // 复制事件

		epi = RB_INSERT(_epoll_rb_socket, &ep->rbr, epi);  // 插入红黑树

		ep->rbcnt ++;  // 计数加一
		
		pthread_mutex_unlock(&ep->mtx);  // 解锁

	} else if (op == EPOLL_CTL_DEL) {  // 删除操作

		pthread_mutex_lock(&ep->mtx);  // 加锁

		struct epitem tmp;
		tmp.sockfd = sockid;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);  // 在红黑树中查找
		if (!epi) {
			
			pthread_mutex_unlock(&ep->mtx);  // 解锁
			return -1;
		}
		
		epi = RB_REMOVE(_epoll_rb_socket, &ep->rbr, epi);  // 从红黑树移除
		if (!epi) {
			
			pthread_mutex_unlock(&ep->mtx);  // 解锁
			return -1;
		}

		ep->rbcnt --;  // 计数减一
		free(epi);  // 释放epitem
		
		pthread_mutex_unlock(&ep->mtx);  // 解锁

	} else if (op == EPOLL_CTL_MOD) {  // 修改操作

		struct epitem tmp;
		tmp.sockfd = sockid;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);  // 在红黑树中查找
		if (epi) {
			epi->event.events = event->events;  // 设置事件
			epi->event.events |= EPOLLERR | EPOLLHUP;  // 添加错误和挂起事件
		} else {
			rte_errno = -ENOENT;  // 未找到
			return -1;
		}

	} 

	return 0;  // 成功

}

// epoll等待函数
int nepoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {

	

	struct eventpoll *ep = (struct eventpoll*)get_hostinfo_fromfd(epfd);  // 根据文件描述符获取epoll实例
	if (!ep || !events || maxevents <= 0) {
		rte_errno = -EINVAL;  // 参数无效
		return -1;
	}

	if (pthread_mutex_lock(&ep->cdmtx)) {  // 加锁
		if (rte_errno == EDEADLK) {
			printf("epoll lock blocked\n");  // 锁阻塞
		}
	}

	
	while (ep->rdnum == 0 && timeout != 0) {  // 当就绪数量为0且超时不为0时

		ep->waiting = 1;  // 设置等待状态
		if (timeout > 0) {  // 如果超时大于0

			struct timespec deadline;  // 截止时间

			clock_gettime(CLOCK_REALTIME, &deadline);  // 获取当前时间
			if (timeout >= 1000) {
				int sec;
				sec = timeout / 1000;  // 秒数
				deadline.tv_sec += sec;  // 添加秒数
				timeout -= sec * 1000;  // 减去已添加的毫秒数
			}

			deadline.tv_nsec += timeout * 1000000;  // 添加纳秒数

			if (deadline.tv_nsec >= 1000000000) {  // 如果纳秒数超过1秒
				deadline.tv_sec++;  // 秒数加一
				deadline.tv_nsec -= 1000000000;  // 纳秒数减一秒
			}

			int ret = pthread_cond_timedwait(&ep->cond, &ep->cdmtx, &deadline);  // 定时等待
			if (ret && ret != ETIMEDOUT) {  // 如果返回值非0且不是超时
				printf("pthread_cond_timewait\n");  // 打印调试信息
				
				pthread_mutex_unlock(&ep->cdmtx);  // 解锁
				
				return -1;
			}
			timeout = 0;  // 设置超时为0
		} else if (timeout < 0) {  // 如果超时小于0

			int ret = pthread_cond_wait(&ep->cond, &ep->cdmtx);  // 无限等待
			if (ret) {  // 如果返回值非0
				printf("pthread_cond_wait\n");  // 打印调试信息
				pthread_mutex_unlock(&ep->cdmtx);  // 解锁

				return -1;
			}
		}
		ep->waiting = 0;  // 设置等待状态为0

	}

	pthread_mutex_unlock(&ep->cdmtx);  // 解锁

	pthread_spin_lock(&ep->lock);  // 加锁

	int cnt = 0;  // 计数
	int num = (ep->rdnum > maxevents ? maxevents : ep->rdnum);  // 实际处理数量
	int i = 0;
	
	while (num != 0 && !LIST_EMPTY(&ep->rdlist)) { //EPOLLET  当数量不为0且就绪列表不为空时

		struct epitem *epi = LIST_FIRST(&ep->rdlist);  // 获取第一个就绪项
		LIST_REMOVE(epi, rdlink);  // 从就绪列表移除
		epi->rdy = 0;  // 设置非就绪状态

		memcpy(&events[i++], &epi->event, sizeof(struct epoll_event));  // 复制事件
		
		num --;  // 数量减一
		cnt ++;  // 计数加一
		ep->rdnum --;  // 就绪数量减一
	}
	
	pthread_spin_unlock(&ep->lock);  // 解锁

	return cnt;  // 返回处理数量
}

#endif

///////////////////////////////////////////

#define BUFFER_SIZE	1024  // 缓冲区大小

#if ENABLE_SINGLE_EPOLL

// TCP服务器入口函数
static int tcp_server_entry(__attribute__((unused))  void *arg)  {

	int listenfd = nsocket(AF_INET, SOCK_STREAM, 0);  // 创建TCP监听套接字
	if (listenfd == -1) {
		return -1;
	}

	struct sockaddr_in servaddr;
	memset(&servaddr, 0, sizeof(struct sockaddr));  // 清零服务地址结构体
	servaddr.sin_family = AF_INET;  // 地址族
	servaddr.sin_addr.s_addr = htonl(INADDR_ANY);  // 任意IP地址
	servaddr.sin_port = htons(9999);  // 端口号
	nbind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr));  // 绑定套接字

	nlisten(listenfd, 10);  // 监听套接字

	int epfd = nepoll_create(1); // event poll  创建epoll实例

	struct epoll_event ev, events[128];
	ev.events = EPOLLIN;  // 可读事件
	ev.data.fd = listenfd;  // 监听套接字
	nepoll_ctl(epfd, EPOLL_CTL_ADD, listenfd, &ev);  // 添加到epoll
	
	char buff[BUFFER_SIZE] = {0};  // 接收缓冲区
	while(1) {

		int nready = nepoll_wait(epfd, events, 128, 5);  // 等待事件
		if (nready < 0) continue;  // 如果出错则继续
		
		int i = 0;
		for (i = 0;i < nready;i ++) {

			if (listenfd == events[i].data.fd) {  // 如果是监听套接字

				
				struct sockaddr_in client;
				socklen_t len = sizeof(client);
				int connfd = naccept(listenfd, (struct sockaddr*)&client, &len);  // 接受连接

				struct epoll_event ev;
				ev.events = EPOLLIN;  // 可读事件
				ev.data.fd = connfd;  // 连接套接字
				nepoll_ctl(epfd, EPOLL_CTL_ADD, connfd, &ev);  // 添加到epoll

			} else { // clientfd  // 如果是客户端套接字

				int connfd = events[i].data.fd;  // 获取连接套接字
				
				int n = nrecv(connfd, buff, BUFFER_SIZE, 0); //block  接收数据(阻塞)
				if (n > 0) {
					printf("recv: %s\n", buff);  // 打印接收的数据
					nsend(connfd, buff, n, 0);  // 发送数据

				} else {

					nepoll_ctl(epfd, EPOLL_CTL_DEL, connfd, NULL);  // 从epoll移除
					nclose(connfd);  // 关闭连接
					
				} 

			}

		}
	}

}

#else

// hook  系统调用钩子函数
// TCP服务器入口函数
static int tcp_server_entry(__attribute__((unused))  void *arg)  {

	int listenfd = nsocket(AF_INET, SOCK_STREAM, 0);  // 创建TCP监听套接字
	if (listenfd == -1) {
		return -1;
	}

	struct sockaddr_in servaddr;
	memset(&servaddr, 0, sizeof(struct sockaddr));  // 清零服务地址结构体
	servaddr.sin_family = AF_INET;  // 地址族
	servaddr.sin_addr.s_addr = htonl(INADDR_ANY);  // 任意IP地址
	servaddr.sin_port = htons(9999);  // 端口号
	nbind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr));  // 绑定套接字

	nlisten(listenfd, 10);  // 监听套接字

	while (1) {
		
		struct sockaddr_in client;
		socklen_t len = sizeof(client);
		int connfd = naccept(listenfd, (struct sockaddr*)&client, &len);  // 接受连接

		char buff[BUFFER_SIZE] = {0};  // 接收缓冲区
		while (1) {

			int n = nrecv(connfd, buff, BUFFER_SIZE, 0); //block  接收数据(阻塞)
			if (n > 0) {
				printf("recv: %s\n", buff);  // 打印接收的数据
				nsend(connfd, buff, n, 0);  // 发送数据

			} else if (n == 0) {  // 如果接收为0

				nclose(connfd);  // 关闭连接
				break;
			} else { //nonblock  // 非阻塞

			}
		}

	}
	nclose(listenfd);  // 关闭监听套接字
	

}

#endif

#endif

///////////////////////////////////////

#if ENABLE_KNI_APP
// ifconfig vEth0 up/down  配置虚拟网络接口

// config_network_if  配置网络接口
// rte_kni_handle_request  KNI处理请求
static int ng_config_network_if(uint16_t port_id, uint8_t if_up) {

	if (!rte_eth_dev_is_valid_port(port_id)) {  // 检查端口是否有效
		return -EINVAL;
	}

	int ret = 0;
	if (if_up) {  // 如果是启用

		rte_eth_dev_stop(port_id);  // 停止设备
		ret = rte_eth_dev_start(port_id);  // 启动设备

	} else {  // 如果是禁用

		rte_eth_dev_stop(port_id);  // 停止设备

	}

	if (ret < 0) {
		printf("Failed to start port : %d\n", port_id);  // 启动失败
	}

	return 0;
}

// 分配KNI
static struct rte_kni *ng_alloc_kni(struct rte_mempool *mbuf_pool) {

	struct rte_kni *kni_hanlder = NULL;  // KNI处理器
	
	struct rte_kni_conf conf;
	memset(&conf, 0, sizeof(conf));  // 清零配置结构体

	snprintf(conf.name, RTE_KNI_NAMESIZE, "vEth%u", gDpdkPortId);  // 设置接口名称
	conf.group_id = gDpdkPortId;  // 设置组ID
	conf.mbuf_size = MAX_PACKET_SIZE;  // 设置MBUF大小
	rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *)conf.mac_addr);  // 获取MAC地址
	rte_eth_dev_get_mtu(gDpdkPortId, &conf.mtu);  // 获取MTU

	print_ethaddr("ng_alloc_kni: ", (struct rte_ether_addr *)conf.mac_addr);  // 打印MAC地址

/*
	struct rte_eth_dev_info dev_info;
	memset(&dev_info, 0, sizeof(dev_info));
	rte_eth_dev_info_get(gDpdkPortId, &dev_info);
	*/

	struct rte_kni_ops ops;
	memset(&ops, 0, sizeof(ops));  // 清零操作结构体

	ops.port_id = gDpdkPortId;  // 设置端口ID
	ops.config_network_if = ng_config_network_if;  // 设置网络接口配置函数
	

	kni_hanlder = rte_kni_alloc(mbuf_pool, &conf, &ops);	 // 分配KNI
	if (!kni_hanlder) {
		rte_exit(EXIT_FAILURE, "Failed to create kni for port : %d\n", gDpdkPortId);  // 分配失败则退出
	}
	
	return kni_hanlder;  // 返回KNI处理器
}

#endif

#if ENABLE_DDOS_DETECT

#define CAPTURE_WINDOWS		256  // 捕获窗口大小

static double tresh = 1200.0;  // 阈值

static uint32_t p_setbits[CAPTURE_WINDOWS] = {0};  // 设置位数组
static uint32_t p_totbits[CAPTURE_WINDOWS] = {0};  // 总位数组
static double p_entropy[CAPTURE_WINDOWS] = {0};  // 熵数组
static int pkt_idx = 0;  // 包索引

/*
 23651/17408, E(nan)
 1805328/4456448 Entropy(nan), Total_Entropy(4339971.575790)
 
  23526/17408, E(nan)
 1805203/4456448 Entropy(nan), Total_Entropy(4339902.272671)
 
  17847/17408, E(nan)
 1799524/4456448 Entropy(nan), Total_Entropy(4336731.547140)
 
  17670/17408, E(nan)
 1799347/4456448 Entropy(nan), Total_Entropy(4336632.027009)
 
  17774/17408, E(nan)
 1799451/4456448 Entropy(nan), Total_Entropy(4336690.507219)

 */

// 计算熵
static double ddos_entropy(double set_bits, double total_bits) {

	return ( - set_bits) * (log2(set_bits) - log2(total_bits)) // 1  第一项
	- (total_bits - set_bits) * (log2(total_bits - set_bits) - log2(total_bits))  // 第二项
	+ log2(total_bits);  // 第三项

}

// 统计位数
static uint32_t count_bit(uint8_t *msg, const uint32_t length) {
	
#if 0
	uint32_t v; // count bits set in this (32-bit value)  统计32位值中设置的位数
	uint32_t c, set_bits = 0; // store the total here  存储总数
	static const int S[5] = {1, 2, 4, 8, 16}; // Magic Binary Numbers  魔法二进制数
	static const int B[5] = {0x55555555, 0x33333333, 0x0F0F0F0F, 0x00FF00FF, 0x0000FFFF};  // 魔法掩码


	uint32_t *ptr = (uint32_t *)msg;  // 指针
	uint32_t *end = (uint32_t *)msg + length;  // 结束指针
	

	while (ptr < end) {  // 遍历

		v = *ptr++;  // 获取值并移动指针
		
		c = v - ((v >> S[0]) & B[0]);  // 计算
		c = ((c >> S[1]) & B[1]) + (c & B[1]);  // 计算
		c = ((c >> S[2]) + c) & B[2];  // 计算
		c = ((c >> S[3]) + c) & B[3];  // 计算
		c = ((c >> S[4]) + c) & B[4];  // 计算

		set_bits += c;  // 累加设置位数
	}
#else

	uint64_t v, set_bits = 0;  // 64位值和设置位数
   	const uint64_t *ptr = (uint64_t *) msg;  // 64位指针
   	const uint64_t *end = (uint64_t *) (msg + length);  // 结束指针
   	
	do {
      v = *(ptr++);  // 获取值并移动指针
      v = v - ((v >> 1) & 0x5555555555555555);                    // reuse input as temporary  重复利用输入作为临时值
      v = (v & 0x3333333333333333) + ((v >> 2) & 0x3333333333333333);     // temp  临时计算
      v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0F;  // 临时计算
      set_bits += (v * 0x0101010101010101) >> (sizeof(v) - 1) * 8; // count  计算位数

    } while(end > ptr);  // 循环直到结束

#endif
	return set_bits;  // 返回设置位数
	
}

// DDoS检测函数
static int ddos_detect(struct rte_mbuf *pkt) {

	static char flag = 0; // 1 ddos, 0 no attack  标志：1表示DDoS攻击，0表示无攻击

	uint8_t *msg = rte_pktmbuf_mtod(pkt, uint8_t * );  // 获取数据包数据
	uint32_t set_bits = count_bit(msg, pkt->buf_len);  // 统计设置位数

	uint32_t tot_bits = pkt->buf_len * 8;  // 总位数

	p_setbits[pkt_idx % CAPTURE_WINDOWS] = set_bits;  // 设置位数数组
	p_totbits[pkt_idx % CAPTURE_WINDOWS] = tot_bits;  // 总位数数组
	p_entropy[pkt_idx % CAPTURE_WINDOWS] = ddos_entropy(set_bits, tot_bits);  // 熵数组

	//printf("\n %u/%u, E(%f)\n", set_bits, tot_bits, p_entropy[pkt_idx % CAPTURE_WINDOWS]);
	if (pkt_idx >= CAPTURE_WINDOWS) {  // 如果索引大于等于窗口大小

		int i = 0;
		uint32_t total_set = 0, total_bit = 0;  // 总设置位数和总位数
		double sum_entropy = 0.0;  // 熵总和
		
		for (i = 0;i < CAPTURE_WINDOWS;i ++) {
			total_set += p_setbits[i]; // set_bits  累加设置位数
			total_bit += p_totbits[i]; // count_bits  累加总位数
			sum_entropy += p_entropy[i];  // 累加熵
		}

		double entropy = ddos_entropy(total_set, total_bit);  // 计算总体熵

	// nan -->  
		//printf("%u/%u Entropy(%f), Total_Entropy(%f)\n", total_set, total_bit, sum_entropy, entropy);
		if (tresh <  sum_entropy - entropy) { // ddos attack  如果阈值小于熵差则为DDoS攻击

			if (!flag) { // detect  如果不是攻击标志
				// 
				rte_exit(EXIT_FAILURE, "ddos attack !!! Entropy(%f) < Total_Entropy(%f)\n", 
					entropy, sum_entropy);  // DDoS攻击检测，退出程序

			}

			flag = 1;  // 设置攻击标志

		} else {

			if (flag) { //  如果是攻击标志
				// 
				printf( "no new !!! Entropy(%f) < Total_Entropy(%f)\n", 
					entropy, sum_entropy);  // 打印非攻击信息
			}

			flag = 0;  // 清除攻击标志

		}
		
		// sum(p_entropy[i])
		// ddos_entropy(sum(set_bits), sum(tot_bits));  // DDoS熵计算

		pkt_idx = (pkt_idx+1) % CAPTURE_WINDOWS + CAPTURE_WINDOWS;  // 更新包索引
	} else {
		pkt_idx ++;  // 索引递增
	}
	

	return 0;  // 返回成功
	
}

#endif

// 主函数
int main(int argc, char *argv[]) {

	if (rte_eal_init(argc, argv) < 0) {  // 初始化EAL
		rte_exit(EXIT_FAILURE, "Error with EAL init\n");  // 初始化失败则退出
		
	}

	// 创建MBUF内存池
	struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf pool", NUM_MBUFS,
		0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (mbuf_pool == NULL) {
		rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");  // 创建失败则退出
	}

#if ENABLE_KNI_APP

	if (-1 == rte_kni_init(gDpdkPortId)) {  // 初始化KNI
		rte_exit(EXIT_FAILURE, "kni init failed\n");  // 初始化失败则退出
	}
	ng_init_port(mbuf_pool);  // 初始化端口
	// kni_alloc  分配KNI
	global_kni = ng_alloc_kni(mbuf_pool);  // 分配KNI

#else	
	ng_init_port(mbuf_pool);  // 初始化端口

#endif


	rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *)gSrcMac);  // 获取本地MAC地址

#if ENABLE_TIMER

	rte_timer_subsystem_init();  // 初始化定时器子系统

	struct rte_timer arp_timer;
	rte_timer_init(&arp_timer);  // 初始化ARP定时器

	uint64_t hz = rte_get_timer_hz();  // 获取定时器频率
	unsigned lcore_id = rte_lcore_id();  // 获取当前核心ID
	rte_timer_reset(&arp_timer, hz, PERIODICAL, lcore_id, arp_request_timer_cb, mbuf_pool);  // 重置ARP定时器

#endif

#if ENABLE_RINGBUFFER

	struct inout_ring *ring = ringInstance();  // 获取环形缓冲区实例
	if (ring == NULL) {
		rte_exit(EXIT_FAILURE, "ring buffer init failed\n");  // 初始化失败则退出
	}

	if (ring->in == NULL) {
		ring->in = rte_ring_create("in ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建输入环
	}
	if (ring->out == NULL) {
		ring->out = rte_ring_create("out ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);  // 创建输出环
	}

#endif

#if ENABLE_MULTHREAD

	lcore_id = rte_get_next_lcore(lcore_id, 1, 0);  // 获取下一个核心ID
	rte_eal_remote_launch(pkt_process, mbuf_pool, lcore_id);  // 在远程核心启动包处理函数

#endif

#if ENABLE_UDP_APP

	lcore_id = rte_get_next_lcore(lcore_id, 1, 0);  // 获取下一个核心ID
	rte_eal_remote_launch(udp_server_entry, mbuf_pool, lcore_id);  // 在远程核心启动UDP服务器

#endif

#if ENABLE_TCP_APP
	
		lcore_id = rte_get_next_lcore(lcore_id, 1, 0);  // 获取下一个核心ID
		rte_eal_remote_launch(tcp_server_entry, mbuf_pool, lcore_id);  // 在远程核心启动TCP服务器
	
#endif


	while (1) {

		// rx  接收
		struct rte_mbuf *rx[BURST_SIZE];
		unsigned num_recvd = rte_eth_rx_burst(gDpdkPortId, 0, rx, BURST_SIZE);  // 突发接收数据包
		if (num_recvd > BURST_SIZE) {
			rte_exit(EXIT_FAILURE, "Error receiving from eth\n");  // 接收错误则退出
		} else if (num_recvd > 0) {
#if ENABLE_DDOS_DETECT
		
			unsigned i = 0;
			for (i = 0;i < num_recvd;i ++) {
				ddos_detect(rx[i]);  // DDoS检测
			}
#endif
			rte_ring_sp_enqueue_burst(ring->in, (void**)rx, num_recvd, NULL);  // 将接收的数据包加入输入环形缓冲区
		}

		
		// tx  发送
		struct rte_mbuf *tx[BURST_SIZE];
		unsigned nb_tx = rte_ring_sc_dequeue_burst(ring->out, (void**)tx, BURST_SIZE, NULL);  // 从输出环形缓冲区取出数据包
		if (nb_tx > 0) {

			rte_eth_tx_burst(gDpdkPortId, 0, tx, nb_tx);  // 突发发送数据包

			unsigned i = 0;
			for (i = 0;i < nb_tx;i ++) {
				rte_pktmbuf_free(tx[i]);  // 释放发送的数据包
			}
			
		}
		


#if ENABLE_TIMER

		static uint64_t prev_tsc = 0, cur_tsc;  // 上一个和当前TSC
		uint64_t diff_tsc;  // TSC差值

		cur_tsc = rte_rdtsc();  // 读取当前TSC
		diff_tsc = cur_tsc - prev_tsc;  // 计算差值
		if (diff_tsc > TIMER_RESOLUTION_CYCLES) {  // 如果差值大于定时器分辨率周期
			rte_timer_manage();  // 管理定时器
			prev_tsc = cur_tsc;  // 更新上一个TSC
		}

#endif


	}

}
