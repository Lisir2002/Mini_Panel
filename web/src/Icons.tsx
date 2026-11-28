import React from 'react'

// 统一 SVG 自绘图标：黑白灰主体 + 主题点缀色，圆润可爱手帐风
type IconProps = { size?: number; className?: string; style?: React.CSSProperties }

function Svg({ size = 20, className, style, children }: IconProps & { children: React.ReactNode }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none"
      className={className} style={style} xmlns="http://www.w3.org/2000/svg"
      stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round">
      {children}
    </svg>
  )
}

// 服务器列表 / 首页：一台带表情的小机器
export const IconServer = (p: IconProps) => (
  <Svg {...p}>
    <rect x="3" y="7" width="18" height="12" rx="3.5" fill="var(--paper, #fff)" />
    <path d="M12 7V4.5" />
    <circle cx="12" cy="3.4" r="1" fill="var(--accent, #d08a68)" stroke="none" />
    <circle cx="9" cy="12" r="1.05" fill="currentColor" stroke="none" />
    <circle cx="15" cy="12" r="1.05" fill="currentColor" stroke="none" />
    <path d="M10.2 15.2q1.8 1.6 3.6 0" strokeWidth={1.5} />
    <circle cx="18.2" cy="16.3" r="1" fill="var(--sage, #8aa382)" stroke="none" />
  </Svg>
)

// 总览监控：折线图 + 高亮点
export const IconChart = (p: IconProps) => (
  <Svg {...p}>
    <path d="M4 5v14h16" strokeWidth={1.5} />
    <path d="M6.5 14.5l3.2-3.8 3 2.2 4.3-5.4" stroke="var(--accent, #d08a68)" strokeWidth={2.1} />
    <circle cx="17" cy="7.5" r="1.6" fill="var(--paper, #fff)" stroke="var(--accent, #d08a68)" strokeWidth={1.6} />
  </Svg>
)

// 服务进程：齿轮
export const IconGear = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="12" cy="12" r="3.1" fill="var(--paper, #fff)" />
    <path d="M12 3.3v2.1M12 18.6v2.1M4.5 12H6.6M17.4 12h2.1M6.7 6.7 8.2 8.2M15.8 15.8l1.5 1.5M17.3 6.7 15.8 8.2M8.2 15.8 6.7 17.3" />
    <circle cx="12" cy="12" r="0.9" fill="var(--mustard, #c7a56b)" stroke="none" />
  </Svg>
)

// 文件管理：文件夹
export const IconFolder = (p: IconProps) => (
  <Svg {...p}>
    <path d="M3.2 7.2a2 2 0 0 1 2-2h3.6l2 2.2h7.8a2 2 0 0 1 2 2v8.4a2 2 0 0 1-2 2H5.2a2 2 0 0 1-2-2Z" fill="var(--paper, #fff)" />
    <path d="M3.2 10.6h17.6" strokeWidth={1.2} opacity={0.55} />
    <circle cx="8.4" cy="15" r="0.95" fill="var(--mustard, #c7a56b)" stroke="none" />
  </Svg>
)

// 告警中心：铃铛
export const IconBell = (p: IconProps) => (
  <Svg {...p}>
    <path d="M6.2 16.4h11.6l-1.3-2.1v-4a4.5 4.5 0 0 0-9 0v4Z" fill="var(--paper, #fff)" />
    <path d="M10.2 18.4a1.9 1.9 0 0 0 3.6 0" />
    <path d="M12 4.3v1.4" />
    <circle cx="12" cy="3.5" r="0.9" fill="var(--accent-2, #b96a58)" stroke="none" />
  </Svg>
)

// 图钉：大头针
export const IconPin = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="12" cy="7" r="3.6" fill="var(--paper, #fff)" />
    <path d="M12 10.6V20" />
    <circle cx="12" cy="7" r="1.1" fill="var(--accent, #d08a68)" stroke="none" />
  </Svg>
)

// 返回 / 箭头
export const IconBack = (p: IconProps) => (
  <Svg {...p}><path d="M14.5 5.5 8 12l6.5 6.5" strokeWidth={2} /></Svg>
)
export const IconArrow = (p: IconProps) => (
  <Svg {...p}><path d="M5 12h13M13 7l5 5-5 5" strokeWidth={2} /></Svg>
)
export const IconSwitch = (p: IconProps) => (
  <Svg {...p}>
    <path d="M4.5 8.5h13l-3-3M19.5 15.5h-13l3 3" strokeWidth={1.9} />
  </Svg>
)

// 手帐本 / 列表
export const IconBook = (p: IconProps) => (
  <Svg {...p}>
    <path d="M5 4.5h11.5a2 2 0 0 1 2 2v13.5a2 2 0 0 0-2-2H5Z" fill="var(--paper, #fff)" />
    <path d="M5 4.5a2 2 0 0 0-2 2v13.5a2 2 0 0 1 2-2" />
    <path d="M8 8.5h7M8 12h7" stroke="var(--accent, #d08a68)" strokeWidth={1.5} />
    <circle cx="8" cy="15.5" r="0.9" fill="var(--sage, #8aa382)" stroke="none" />
  </Svg>
)

// 单个文件
export const IconFile = (p: IconProps) => (
  <Svg {...p}>
    <path d="M6 3.5h8l4 4V20a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1Z" fill="var(--paper, #fff)" />
    <path d="M14 3.5v4h4" />
    <path d="M8.5 12h6M8.5 15.5h5" stroke="var(--accent, #d08a68)" strokeWidth={1.4} />
  </Svg>
)

// 剪刀（装饰）
export const IconScissors = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="6" cy="17.5" r="2.2" />
    <circle cx="17" cy="17.5" r="2.2" />
    <path d="M7.6 15.8 18 4.5M16.4 15.8 6 4.5" />
    <circle cx="12" cy="11.5" r="0.9" fill="var(--mustard, #c7a56b)" stroke="none" />
  </Svg>
)

// 闪亮（装饰）
export const IconSpark = (p: IconProps) => (
  <Svg {...p}>
    <path d="M12 3.2 13.9 9.4 20 11.3 13.9 13.2 12 19.4 10.1 13.2 4 11.3 10.1 9.4Z"
      fill="var(--mustard, #c7a56b)" stroke="none" />
  </Svg>
)

// 站点管理：一张贴着网址标签的小卡片/浏览器窗口
export const IconSite = (p: IconProps) => (
  <Svg {...p}>
    <rect x="3" y="4.5" width="18" height="15" rx="2.8" fill="var(--paper, #fff)" />
    <path d="M3 9h18" strokeWidth={1.3} />
    <circle cx="6" cy="6.8" r="0.7" fill="var(--accent, #d08a68)" stroke="none" />
    <circle cx="8.4" cy="6.8" r="0.7" fill="var(--mustard, #c7a56b)" stroke="none" />
    <path d="M7 13h7M7 16h4.5" stroke="var(--accent, #d08a68)" strokeWidth={1.4} />
    <circle cx="17" cy="15" r="2.2" stroke="var(--sage, #8aa382)" strokeWidth={1.4} />
    <path d="M17 13.6v1.4l1 .7" stroke="var(--sage, #8aa382)" strokeWidth={1.2} />
  </Svg>
)

// 上传：向上箭头 + 托盘
export const IconUpload = (p: IconProps) => (
  <Svg {...p}>
    <path d="M12 16V4M7.5 8.5 12 4l4.5 4.5" />
    <path d="M4.5 15v3a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-3" />
  </Svg>
)

// 刷新探测：旋转箭头
export const IconRefresh = (p: IconProps) => (
  <Svg {...p}>
    <path d="M19 8a8 8 0 1 0 1 5" />
    <path d="M19 4v4h-4" />
  </Svg>
)

// 锁（鉴权状态）
export const IconLock = (p: IconProps) => (
  <Svg {...p}>
    <rect x="5" y="10.5" width="14" height="10" rx="2.4" fill="var(--paper, #fff)" />
    <path d="M8 10.5V7a4 4 0 0 1 8 0v3.5" />
    <circle cx="12" cy="15.5" r="1" fill="var(--accent, #d08a68)" stroke="none" />
  </Svg>
)
