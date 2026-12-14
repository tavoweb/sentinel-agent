package desktop

type InputEventType string

const (
	EventMouseMove   InputEventType = "mouse_move"
	EventMouseDown   InputEventType = "mouse_down"
	EventMouseUp     InputEventType = "mouse_up"
	EventMouseScroll InputEventType = "mouse_scroll"
	EventKeyDown     InputEventType = "key_down"
	EventKeyUp       InputEventType = "key_up"
	EventKeyCombo    InputEventType = "key_combo"
	EventText        InputEventType = "text"
)

type InputEvent struct {
	Type         InputEventType `json:"type"`
	X            int            `json:"x,omitempty"`
	Y            int            `json:"y,omitempty"`
	ClientW      int            `json:"client_w,omitempty"`
	ClientH      int            `json:"client_h,omitempty"`
	DisplayIndex int            `json:"display_index,omitempty"` // 0: All / Virtual, 1: Display 1, 2: Display 2...
	Button       int            `json:"button,omitempty"`        // 0: Left, 1: Middle, 2: Right
	DeltaY       int            `json:"delta_y,omitempty"`
	Key          string         `json:"key,omitempty"`
	Code         string         `json:"code,omitempty"`
	KeyCode      int            `json:"key_code,omitempty"`
	Alt          bool           `json:"alt,omitempty"`
	Ctrl         bool           `json:"ctrl,omitempty"`
	Shift        bool           `json:"shift,omitempty"`
	Meta         bool           `json:"meta,omitempty"`
	Combo        string         `json:"combo,omitempty"` // e.g. "ctrl_alt_del", "win", "alt_tab"
}

type MonitorInfo struct {
	Index     int    `json:"index"` // 0 = all screens, 1 = display 1, 2 = display 2...
	Name      string `json:"name"`
	X         int    `json:"x"`
	Y         int    `json:"y"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	IsPrimary bool   `json:"is_primary"`
}

type ScreenInfo struct {
	Width    int           `json:"width"`
	Height   int           `json:"height"`
	Monitors []MonitorInfo `json:"monitors,omitempty"`
}
