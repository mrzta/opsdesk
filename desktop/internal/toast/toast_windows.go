//go:build windows

package toast

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	classDocument = "Windows.Data.Xml.Dom.XmlDocument"
	classToast    = "Windows.UI.Notifications.ToastNotification"
	classManager  = "Windows.UI.Notifications.ToastNotificationManager"
)

// Interface ids, from the Windows SDK's windows.ui.notifications and windows.data.xml.dom.
var (
	iidDocument   = windows.GUID{Data1: 0xf7f3a506, Data2: 0x1e87, Data3: 0x42d6, Data4: [8]byte{0xbc, 0xfb, 0xb8, 0xc8, 0x09, 0xfa, 0x54, 0x94}}
	iidDocumentIO = windows.GUID{Data1: 0x6cd0e74e, Data2: 0xee65, Data3: 0x4489, Data4: [8]byte{0x9e, 0xbf, 0xca, 0x43, 0xe8, 0x7b, 0xa6, 0x37}}
	iidFactory    = windows.GUID{Data1: 0x04124b20, Data2: 0x82c6, Data3: 0x4229, Data4: [8]byte{0xb1, 0x09, 0xfd, 0x9e, 0xd4, 0x66, 0x2b, 0x53}}
	iidToast2     = windows.GUID{Data1: 0x9dfb9fd1, Data2: 0x143a, Data3: 0x490e, Data4: [8]byte{0x90, 0xbf, 0xb9, 0xfb, 0xa7, 0x13, 0x2d, 0xe7}}
	iidStatics    = windows.GUID{Data1: 0x50ac103f, Data2: 0xd235, Data3: 0x4598, Data4: [8]byte{0xbb, 0xef, 0x98, 0xfe, 0x4d, 0x1a, 0x3a, 0xd4}}
	iidStatics2   = windows.GUID{Data1: 0x7ab93c52, Data2: 0x0e48, Data3: 0x4750, Data4: [8]byte{0xba, 0x9d, 0x1a, 0x41, 0x13, 0x98, 0x18, 0x47}}
)

const (
	// IToastNotificationFactory : IInspectable : IUnknown
	factoryCreate = 6
	// IXmlDocumentIO : IInspectable : IUnknown
	documentLoadXML = 6
	// IToastNotification2 : IInspectable : IUnknown (put_Tag, get_Tag, put_Group)
	toastPutTag   = 6
	toastPutGroup = 8
	// IToastNotificationManagerStatics : IInspectable : IUnknown
	managerNotifierWithID = 7
	// IToastNotificationManagerStatics2 : IInspectable : IUnknown
	managerGetHistory = 6
	// IToastNotifier : IInspectable : IUnknown
	notifierShow    = 6
	notifierSetting = 8
	// IToastNotificationHistory : IInspectable : IUnknown
	historyRemoveTagGroupID = 8
	historyClearID          = 12
)

// Show puts the note on screen and into the action centre. The app must be registered.
func Show(app App, n Note) error {
	if err := errors.Join(checkID(app), checkScheme(app)); err != nil {
		return err
	}
	return winrt(func() error {
		toast, err := build(document(app, n))
		if err != nil {
			return err
		}
		defer toast.release()
		if err := label(toast, key(n.ID), group(n.Group)); err != nil {
			return err
		}
		notifier, err := openNotifier(app.ID)
		if err != nil {
			return err
		}
		defer notifier.release()
		return notifier.call("show the notification", notifierShow, uintptr(toast.p))
	})
}

// build loads the XML and makes a ToastNotification from it.
func build(text string) (object, error) {
	raw, err := activate(classDocument)
	if err != nil {
		return object{}, err
	}
	defer raw.release()
	io, err := raw.query("read the notification layout", iidDocumentIO)
	if err != nil {
		return object{}, err
	}
	defer io.release()
	if err := withStrings(func(h []uintptr) error {
		return io.call("load the notification text", documentLoadXML, h[0])
	}, text); err != nil {
		return object{}, err
	}
	doc, err := raw.query("read the notification layout", iidDocument)
	if err != nil {
		return object{}, err
	}
	defer doc.release()
	maker, err := factory(classToast, iidFactory)
	if err != nil {
		return object{}, err
	}
	defer maker.release()
	var toast object
	err = maker.call("create the notification", factoryCreate, uintptr(doc.p), uintptr(unsafe.Pointer(&toast.p)))
	return got("create the notification", toast, err)
}

// label sets what a later Show or Remove finds the note by.
func label(toast object, tag, group string) error {
	two, err := toast.query("label the notification", iidToast2)
	if err != nil {
		return err
	}
	defer two.release()
	return withStrings(func(h []uintptr) error {
		if tag != "" {
			if err := two.call("tag the notification", toastPutTag, h[0]); err != nil {
				return err
			}
		}
		return two.call("group the notification", toastPutGroup, h[1])
	}, tag, group)
}

func openNotifier(id string) (object, error) {
	manager, err := factory(classManager, iidStatics)
	if err != nil {
		return object{}, err
	}
	defer manager.release()
	var notifier object
	err = withStrings(func(h []uintptr) error {
		return manager.call("open the notifier", managerNotifierWithID, h[0], uintptr(unsafe.Pointer(&notifier.p)))
	}, id)
	return got("open the notifier", notifier, err)
}

// withHistory gives f the action centre's history.
func withHistory(f func(history object) error) error {
	return winrt(func() error {
		manager, err := factory(classManager, iidStatics2)
		if err != nil {
			return err
		}
		defer manager.release()
		var history object
		err = manager.call("open the action centre", managerGetHistory, uintptr(unsafe.Pointer(&history.p)))
		history, err = got("open the action centre", history, err)
		if err != nil {
			return err
		}
		defer history.release()
		return f(history)
	})
}

// Remove takes a note out of the action centre. One that is not there is not an error.
func Remove(app App, groupName, id string) error {
	if err := checkID(app); err != nil {
		return err
	}
	if id == "" {
		return errors.New("notifications: no id to remove")
	}
	err := withHistory(func(history object) error {
		return withStrings(func(h []uintptr) error {
			return history.call("remove the notification", historyRemoveTagGroupID, h[0], h[1], h[2])
		}, key(id), group(groupName), app.ID)
	})
	if notFound(err) {
		return nil
	}
	return err
}

// clearAll takes every note of the app out of the action centre.
func clearAll(id string) error {
	return withHistory(func(history object) error {
		return withStrings(func(h []uintptr) error {
			return history.call("clear the notifications", historyClearID, h[0])
		}, id)
	})
}

// Allowed says whether Windows will show the app's notifications, and if not, why.
func Allowed(app App) (bool, string) {
	if err := checkID(app); err != nil {
		return false, err.Error()
	}
	var setting int32
	err := winrt(func() error {
		notifier, err := openNotifier(app.ID)
		if err != nil {
			return err
		}
		defer notifier.release()
		return notifier.call("read the notification setting", notifierSetting, uintptr(unsafe.Pointer(&setting)))
	})
	switch {
	case notFound(err):
		return true, "" // Windows knows nothing of an app until its first notification
	case err != nil:
		return false, err.Error()
	}
	// NotificationSetting
	switch setting {
	case 0:
		return true, ""
	case 1:
		return false, "Notifications are turned off for this app in Windows settings."
	case 2:
		return false, "Notifications are turned off for your Windows account."
	case 3:
		return false, "Notifications are turned off by your organisation's policy."
	}
	return false, "Windows does not allow notifications from this app."
}
